import numpy as np

from scripts.evaluate_horizon_ensemble import exact_trials
from scripts.audit_dual_threshold import grid


def test_exhaustive_threshold_audit_matches_brute_force_with_ties():
    labels = np.array([0, 1, 0, 1, 1, 0])
    probabilities = np.array([0., .2, .2, .8, 1., 1.])
    trials = list(exact_trials(labels, probabilities))
    assert len(trials) == len(np.unique(probabilities)) + 1
    seen = set()
    for row in trials:
        predicted = probabilities >= row['threshold']
        seen.add(tuple(predicted))
        assert row['tp'] == int(np.sum(predicted & (labels == 1)))
        assert row['fp'] == int(np.sum(predicted & (labels == 0)))
        assert row['tn'] == int(np.sum(~predicted & (labels == 0)))
        assert row['fn'] == int(np.sum(~predicted & (labels == 1)))
    brute = {tuple(probabilities >= t) for t in
             np.r_[probabilities, np.nextafter(probabilities, np.inf)]}
    assert seen == brute


def test_dual_threshold_histogram_matches_all_brute_force_pairs():
    labels = np.array([0, 1, 0, 1, 1, 0])
    first = np.array([0., .2, .2, .8, 1., 1.])
    second = np.array([.1, .9, .5, .5, .1, .1])
    for mode in ('and', 'or'):
        for fp_cap in (None, 1):
            audited = grid(labels, first, second, mode, fp_cap)
            correct = []
            for a in np.r_[np.unique(first), np.nextafter(first.max(), np.inf)]:
                for b in np.r_[np.unique(second), np.nextafter(second.max(), np.inf)]:
                    p = ((first >= a) & (second >= b) if mode == 'and' else
                         (first >= a) | (second >= b))
                    tp = int(np.sum(p & (labels == 1)))
                    fp = int(np.sum(p & (labels == 0)))
                    if fp_cap is None or fp <= fp_cap:
                        correct.append(tp - fp if fp_cap is None else tp * (len(labels) + 1) - fp)
            result = (audited['tp'] - audited['fp'] if fp_cap is None else
                      audited['tp'] * (len(labels) + 1) - audited['fp'])
            assert result == max(correct)
