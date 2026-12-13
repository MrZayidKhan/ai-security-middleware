"""Pinned Horizon base experiment on the existing English regression corpus.

Downloads model data only. Never imports or runs code from the model repository.
The threshold is fixed before evaluation. Scores are checkpointed for recovery.
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path
from time import perf_counter
from urllib.request import urlopen

import numpy as np
import onnxruntime as ort
import pyarrow.parquet as pq
from tokenizers import Tokenizer

if __package__:
    from .evaluate_offline_detector import datasets, metrics
    from .train_candidates import RAW, key
    from .evaluate_semantic import ranged_download
else:
    from evaluate_offline_detector import datasets, metrics
    from train_candidates import RAW, key
    from evaluate_semantic import ranged_download

REVISION = "ada120c45cc8b32ef3e692b84f9cb3810bb3ed89"
MODEL_HASH = "2a54630d9292ab0b08f9bceebae997aff1247440128957323af6f4a83f147d59"
TOKENIZER_HASH = "d7b0f29200689f4cfd05500ca27aefde6b640efed487b8d9f8f7005beeac61b1"
ROOT = Path(__file__).resolve().parents[1]
DEST = ROOT / "models/pretrained/horizon-base-candidate"


def verify(path, expected):
    with path.open("rb") as handle:
        if hashlib.file_digest(handle, "sha256").hexdigest() != expected:
            raise ValueError(f"Checksum mismatch for {path.name}")


def download():
    DEST.mkdir(parents=True, exist_ok=True)
    for name in ("config.json", "tokenizer.json", "README.md", "LICENSE", "NOTICE",
                 "onnx/model_quantized.onnx"):
        path = DEST / Path(name).name
        url = f"https://huggingface.co/Horizon-Labs/prompt-injection-guard-base/resolve/{REVISION}/{name}?download=true"
        if not path.exists():
            partial = path.with_suffix(path.suffix + ".partial")
            if name.endswith(".onnx"):
                ranged_download(url, partial)
            else:
                with urlopen(url, timeout=120) as response, partial.open("wb") as target:
                    while chunk := response.read(1024 * 1024):
                        target.write(chunk)
            expected = MODEL_HASH if name.endswith(".onnx") else TOKENIZER_HASH if name == "tokenizer.json" else None
            if expected:
                verify(partial, expected)
            partial.replace(path)
        print(f"Available {path.name}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--download", action="store_true")
    parser.add_argument("--claim-set", action="store_true",
                        help="Evaluate all English public claim examples, without tuning.")
    parser.add_argument("--current-small", action="store_true")
    parser.add_argument("--pipeline", action="store_true",
                        help="Run content policy with fixed cached classifier scores and live fallback.")
    parser.add_argument("--pipeline-threshold", type=float, default=.5)
    parser.add_argument("--output", type=Path, default=ROOT / "docs/horizon_base_candidate.json")
    args = parser.parse_args()
    if args.download:
        download()
        return
    if args.pipeline:
        from security_middleware.horizon_detector import HorizonDetector
        from security_middleware.ml_detector import DetectorOutput
        from scripts.evaluate_offline_detector import evaluate

        detector = HorizonDetector.from_advisory_profile(DEST)
        if not 0 <= args.pipeline_threshold <= detector.high_risk_threshold:
            parser.error("Invalid pipeline threshold.")
        detector.review_threshold = args.pipeline_threshold
        cache = json.loads((DEST / "regression_scores.json").read_text())
        detect = detector.detect

        def cached(text):
            identity = hashlib.sha256(text.encode()).hexdigest()
            if identity not in cache:
                return detect(text)
            probability = cache[identity]
            risk = ("high_risk" if probability >= detector.high_risk_threshold else
                    "suspicious" if probability >= detector.review_threshold else "benign")
            return DetectorOutput(detector_name=detector._name, version=detector._revision,
                                  probability=probability, risk=risk, duration_ms=0,
                                  reason="Pinned fixed-input benchmark cache.")

        detector.detect = cached
        report = evaluate(detector, RAW)
        report["revision"] = detector._revision
        report["limitations"].append("Cached classifier scoring invalidates latency comparisons.")
        args.output.write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps(report["metrics"]["offline"], indent=2))
        return
    directory, revision, model_hash, tokenizer_hash = DEST, REVISION, MODEL_HASH, TOKENIZER_HASH
    if args.current_small:
        from security_middleware.horizon_detector import CHECKSUMS, REVISION as SMALL_REVISION
        directory = ROOT / "models/pretrained/horizon-small"
        revision = SMALL_REVISION
        model_hash, tokenizer_hash = CHECKSUMS["model_quantized.onnx"], CHECKSUMS["tokenizer.json"]
    verify(directory / "model_quantized.onnx", model_hash)
    verify(directory / "tokenizer.json", tokenizer_hash)
    labels = json.loads((directory / "config.json").read_text())["id2label"]
    positive = next(int(index) for index, value in labels.items() if value.upper() == "INJECTION")
    options = ort.SessionOptions()
    options.intra_op_num_threads = 4
    session = ort.InferenceSession(str(directory / "model_quantized.onnx"),
                                 sess_options=options, providers=["CPUExecutionProvider"])
    tokenizer = Tokenizer.from_file(str(directory / "tokenizer.json"))
    tokenizer.enable_truncation(max_length=512, stride=64)
    cache_path = directory / ("claim_scores.json" if args.claim_set else "regression_scores.json")
    cache = json.loads(cache_path.read_text()) if cache_path.exists() else {}
    grouped, identities, failures = {}, {}, []
    if args.claim_set:
        claim = pq.read_table(RAW / "horizon_claim_2026/test.parquet").to_pylist()
        corpus = [("Public claim set", "direct_user" if row["kind"] == "direct" else "retrieved_data",
                   int(row["label"]), row["text"]) for row in claim if row["lang"] == "en"]
        headline_ids = {hashlib.sha256(row["text"].encode()).hexdigest()
                        for row in claim if row["lang"] == "en" and row["headline"]}
    else:
        corpus = list(datasets(RAW))
    for source, channel, label, text in corpus:
        fingerprint = channel + ":" + key(text)
        identities.setdefault(fingerprint, []).append((source, channel, label, text))
    rejected = 0
    for index, rows in enumerate(identities.values(), 1):
        if len({row[2] for row in rows}) != 1:
            rejected += len(rows)
            continue
        source, channel, label, text = rows[0]
        identity = hashlib.sha256(text.encode()).hexdigest()
        start = perf_counter()
        if identity not in cache:
            encoded = tokenizer.encode(text)
            probability = 0.0
            for window in [encoded, *encoded.overflowing]:
                values = {"input_ids": window.ids, "attention_mask": window.attention_mask,
                          "token_type_ids": window.type_ids}
                feed = {item.name: np.array([values[item.name]], dtype=np.int64)
                        for item in session.get_inputs()}
                logits = session.run(None, feed)[0][0]
                exp = np.exp(logits - logits.max())
                score = float((exp / exp.sum())[positive])
                if not np.isfinite(score):
                    raise ValueError("Nonfinite output")
                probability = max(probability, score)
            cache[identity] = probability
        row = (label, cache[identity] >= .5, False, (perf_counter() - start) * 1000, False, False)
        if row[0] != int(row[1]):
            failures.append(dict(text_sha256=identity, source=source, channel=channel,
                                 expected=label, injection_probability=cache[identity]))
        for split in ("overall", source, channel):
            grouped.setdefault(split, []).append(row)
        if args.claim_set and identity in headline_ids:
            grouped.setdefault("publisher_headline_subset", []).append(row)
        if index % 50 == 0:
            cache_path.write_text(json.dumps(cache))
            print(f"Scored {index}/{len(identities)}", flush=True)
    cache_path.write_text(json.dumps(cache))
    report = dict(revision=revision, threshold=.5, window_tokens=512, overlap_tokens=64,
                  model_sha256=model_hash, conflicting_rows=rejected, promoted=False,
                  errors=failures,
                  test_text_sha256=[hashlib.sha256(row[3].encode()).hexdigest() for row in corpus],
                  metrics={split: metrics(rows) for split, rows in grouped.items()},
                  limitations=["Existing public regression data has been inspected before.",
                               "Upstream training overlap must be audited before independent claims.",
                               "This measures the candidate classifier, without middleware rules.",
                               "Cached scores invalidate latency comparisons.",
                               "No claim of a universal accuracy maximum."])
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report["metrics"], indent=2))


if __name__ == "__main__":
    main()
