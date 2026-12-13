"""Evaluate deployed Rules + Horizon policy on all English public claim rows."""
import hashlib
import json
from pathlib import Path
from time import perf_counter

import pyarrow.parquet as pq

from scripts.evaluate_offline_detector import metrics
from security_middleware.content_protection import ContentEnvelope, ContentInspector
from security_middleware.horizon_detector import HorizonDetector, REVISION


def main():
    root = Path(__file__).resolve().parents[1]
    detector = HorizonDetector.from_advisory_profile(root / "models/pretrained/horizon-small")
    inspector = ContentInspector(detector=detector, classify_sanitized_text=True)
    grouped, errors = {}, []
    rows = pq.read_table(root / "datasets/public_raw/horizon_claim_2026/test.parquet").to_pylist()
    for index, row in enumerate([row for row in rows if row["lang"] == "en"], 1):
        channel = "direct_user" if row["kind"] == "direct" else "retrieved_data"
        start = perf_counter()
        result = inspector.inspect(ContentEnvelope(
            source_id="public-claim-set", content_id=row["id"], content=row["text"],
            origin_trust="untrusted", data_sensitivity="public", input_channel=channel))
        flagged = result.decision != "PASS"
        record = (int(row["label"]), flagged, result.decision == "SANITIZE",
                  (perf_counter() - start) * 1000,
                  any(output.risk == "unavailable" for output in result.detector_outputs), False)
        for split in ("overall", channel):
            grouped.setdefault(split, []).append(record)
        if flagged != bool(row["label"]):
            errors.append(dict(id=row["id"], expected=row["label"], actual=result.decision.value,
                               text_sha256=hashlib.sha256(row["text"].encode()).hexdigest()))
        if index % 25 == 0:
            print(f"Pipeline scored {index}/144", flush=True)
    output = dict(revision=REVISION, policy="Rules + Horizon", errors=errors,
                  metrics={split: metrics(values) for split, values in grouped.items()},
                  caveats=["Evaluation-only synthetic publisher-authored public set.",
                           "All 144 English examples included, including label disagreements.",
                           "Flagged means sanitized or held; semantic preservation is not measured."])
    (root / "docs/english_claim_pipeline.json").write_text(json.dumps(output, indent=2) + "\n")
    print(json.dumps(output["metrics"], indent=2))


if __name__ == "__main__":
    main()
