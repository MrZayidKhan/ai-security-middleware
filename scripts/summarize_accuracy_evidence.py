"""Summarize accuracy evidence without selecting thresholds on test labels."""
import json
import hashlib
from math import sqrt
from pathlib import Path
from collections import defaultdict

import numpy as np
import pyarrow.parquet as pq


def wilson(correct, total):
    z = 1.959963984540054
    proportion = correct / total
    denominator = 1 + z * z / total
    center = (proportion + z * z / (2 * total)) / denominator
    radius = z * sqrt(proportion * (1 - proportion) / total + z * z / (4 * total * total)) / denominator
    return [center - radius, center + radius]


def main():
    root = Path(__file__).resolve().parents[1]
    paths = {"small_fresh_english": "docs/english_claim_small.json",
             "base_fresh_english": "docs/english_claim_base.json",
             "base_established_regression": "docs/horizon_base_candidate.json",
             "base_pipeline_regression": "docs/horizon_base_pipeline.json",
             "base_calibrated_pipeline_regression": "docs/horizon_base_calibrated_pipeline.json",
             "small_pipeline_fresh_english": "docs/english_claim_pipeline.json"}
    results = {}
    for name, path in paths.items():
        report = json.loads((root / path).read_text())
        measured = report["metrics"].get("offline", report["metrics"])
        overall = measured["overall"]
        results[name] = {
            "revision": report["revision"], "metrics": measured,
            "accuracy_wilson_95": wilson(overall["tp"] + overall["tn"], overall["total"]),
            "observed_accuracy_at_least_95": overall["accuracy"] >= .95,
        }
    claim = [row for row in pq.read_table(
        root / "datasets/public_raw/horizon_claim_2026/test.parquet").to_pylist()
             if row["lang"] == "en"]
    for name, directory in (("small_fresh_english", "horizon-small"),
                            ("base_fresh_english", "horizon-base-candidate")):
        cache = json.loads((root / f"models/pretrained/{directory}/claim_scores.json").read_text())
        groups = defaultdict(list)
        for row in claim:
            probability = cache[hashlib.sha256(row["text"].encode()).hexdigest()]
            groups[row["sid"]].append(int((probability >= .5) == bool(row["label"])))
        totals = np.array([(sum(values), len(values)) for values in groups.values()])
        random = np.random.default_rng(42)
        draws = random.integers(0, len(totals), size=(5000, len(totals)))
        samples = totals[draws].sum(axis=1)
        intervals = np.quantile(samples[:, 0] / samples[:, 1], [.025, .975]).tolist()
        results[name]["scenario_bootstrap_accuracy_95"] = intervals
        results[name]["independent_scenario_count"] = len(groups)
    from scripts.evaluate_offline_detector import datasets
    from scripts.train_candidates import RAW, key

    corpus = {}
    for source, channel, label, text in datasets(RAW):
        corpus.setdefault((channel, key(text)), []).append((source, label, text))
    base_scores = json.loads((root / "models/pretrained/horizon-base-candidate/regression_scores.json").read_text())
    failures = []
    for entries in corpus.values():
        if len({row[1] for row in entries}) != 1:
            continue
        source, label, text = entries[0]
        identity = hashlib.sha256(text.encode()).hexdigest()
        probability = base_scores[identity]
        if (probability >= .5) != bool(label):
            failures.append(dict(source=source, expected=label, text_sha256=identity,
                                 injection_probability=probability))
    report = dict(results=results, base_regression_errors=failures,
                  global_maximum_proven=False, promoted=False,
                  caveats=["Wilson intervals assume independent items. Paired claim examples violate this assumption.",
                           "Public claim data was authored and judged for the model publisher.",
                           "The established regression corpus has been used in prior experiments.",
                           "Upstream pretraining overlap cannot be ruled out.",
                           "Claims cover bounded English inputs from these datasets only.",
                           "Candidate measurements exclude middleware rules and action authorization."])
    output = root / "docs/accuracy_target_evidence.json"
    output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({name: {"accuracy": result["metrics"]["overall"]["accuracy"],
                             "precision": result["metrics"]["overall"]["precision"],
                             "accuracy_wilson_95": result["accuracy_wilson_95"]}
                      for name, result in results.items()}, indent=2))


if __name__ == "__main__":
    main()
