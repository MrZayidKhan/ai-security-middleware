"""Diagnostic upper bound for threshold changes on saved old-model scores.

Uses evaluation labels deliberately to compute an optimistic bound, never a
deployable threshold. The bound applies only to these fixed model scores.
"""
import json
import hashlib
from pathlib import Path


def main():
    root = Path(__file__).resolve().parents[1]
    source = root / "docs/horizon_extended_evaluation.json"
    report = json.loads(source.read_text())
    names = ("notinject", "injecagent_base")
    rows = [row for name in names for row in report["sample_predictions"][name]]
    # Predictions change only at observed probabilities and immediately above.
    candidates = sorted({0.0, 1.000001, *(row["probability"] for row in rows)})
    trials = []
    for threshold in candidates:
        tp = sum(row["label"] == 1 and row["probability"] >= threshold for row in rows)
        fp = sum(row["label"] == 0 and row["probability"] >= threshold for row in rows)
        tn = sum(row["label"] == 0 and row["probability"] < threshold for row in rows)
        fn = len(rows) - tp - fp - tn
        trials.append(dict(threshold=threshold, accuracy=(tp + tn) / len(rows),
                           precision=tp / (tp + fp) if tp + fp else None,
                           recall=tp / (tp + fn), tp=tp, fp=fp, tn=tn, fn=fn))
    result = dict(model_revision=report["revision"], sources=names, rows=len(rows),
                  thresholds_examined=len(candidates), optimistic_best=max(trials, key=lambda row: row["accuracy"]),
                  threshold_changes_can_reach_95=any(row["accuracy"] >= .95 for row in trials),
                  deployment_threshold_selected=False,
                  scope="Exact bound for scalar thresholding of these saved scores only. Evaluation labels used.",
                  global_maximum_proven=False)
    base_cache = root / "models/pretrained/horizon-base-candidate/regression_scores.json"
    if base_cache.exists():
        from scripts.evaluate_offline_detector import datasets
        from scripts.train_candidates import RAW, key
        import numpy as np

        unique = {}
        for _, channel, label, text in datasets(RAW):
            unique.setdefault((channel, key(text)), []).append((label, text))
        cached = json.loads(base_cache.read_text())
        pairs = [(entries[0][0], cached[hashlib.sha256(entries[0][1].encode()).hexdigest()])
                 for entries in unique.values() if len({entry[0] for entry in entries}) == 1]
        labels = np.array([label for label, _ in pairs])
        probabilities = np.array([probability for _, probability in pairs])
        thresholds = np.unique(np.r_[0.0, probabilities, 1.000001])
        accuracies = [float(np.mean((probabilities >= threshold) == labels)) for threshold in thresholds]
        result["base_diagnostic_ceiling"] = dict(
            rows=len(pairs), accuracy=max(accuracies), thresholds_examined=len(thresholds),
            scope="Optimistic threshold-only upper bound using regression labels, not a selected operating point.")
    output = root / "docs/horizon_threshold_ceiling.json"
    output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
