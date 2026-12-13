"""Exhaust all independent thresholds for AND/OR of two frozen model scores."""
import hashlib
import json

import numpy as np

from scripts.evaluate_horizon_ensemble import ROOT
from scripts.evaluate_offline_detector import datasets, metrics
from scripts.train_candidates import RAW, key


def grid(labels, first, second, mode, fp_cap=None):
    """Suffix histograms enumerate every possible threshold pair, including ties."""
    a, b = np.unique(first), np.unique(second)
    ai, bi = np.searchsorted(a, first), np.searchsorted(b, second)
    counts = []
    for label in (0, 1):
        hist = np.zeros((len(a) + 1, len(b) + 1), dtype=np.int32)
        chosen = labels == label
        np.add.at(hist, (ai[chosen], bi[chosen]), 1)
        suffix = hist[::-1, ::-1].cumsum(axis=0, dtype=np.int32).cumsum(axis=1, dtype=np.int32)[::-1, ::-1]
        if mode == 'or':
            suffix = suffix[:, :1] + suffix[:1, :] - suffix
        counts.append(suffix)
    fp, tp = counts
    if fp_cap is None:
        objective = tp - fp  # Correct = true positives + negatives - false positives.
    else:
        objective = np.where(fp <= fp_cap, tp * (len(labels) + 1) - fp, -10**9)
    i, j = np.unravel_index(int(objective.argmax()), objective.shape)
    thresholds_a = np.r_[a, np.nextafter(a[-1], np.inf)]
    thresholds_b = np.r_[b, np.nextafter(b[-1], np.inf)]
    true_positive, false_positive = int(tp[i, j]), int(fp[i, j])
    return dict(mode=mode, small_threshold=float(thresholds_a[i]), base_threshold=float(thresholds_b[j]),
                tp=true_positive, fp=false_positive, tn=int((labels == 0).sum()) - false_positive,
                fn=int((labels == 1).sum()) - true_positive,
                accuracy=(true_positive + int((labels == 0).sum()) - false_positive) / len(labels),
                threshold_pairs_examined=int(objective.size))


def main():
    unique = {}
    for _, channel, label, text in datasets(RAW):
        unique.setdefault((channel, key(text)), []).append((label, text))
    rows = [r[0] for r in unique.values() if len({x[0] for x in r}) == 1]
    arrays = []
    for folder in ('horizon-small', 'horizon-base-candidate'):
        cached = json.loads((ROOT / 'models/pretrained' / folder / 'regression_scores.json').read_text())
        arrays.append(np.array([cached[hashlib.sha256(t.encode()).hexdigest()] for _, t in rows]))
    labels = np.array([r[0] for r in rows])
    results = [grid(labels, *arrays, mode) for mode in ('and', 'or')]
    report = dict(regression_rows=len(rows), diagnostic_results=results,
                  diagnostic_best=max(results, key=lambda r: r['accuracy']),
                  scope='Exact exhaustive independent scalar thresholds with AND/OR, fixed scores only.',
                  regression_labels_used=True, promoted=False, global_maximum_proven=False)
    (ROOT / 'docs/horizon_dual_threshold_audit.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
