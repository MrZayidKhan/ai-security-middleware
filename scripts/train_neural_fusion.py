"""Evaluate a regularized neural head on two frozen neural detector scores.

Uses cached, pinned-model scores. No lexical features and no regression-label
selection. The reused development validation and public regression are not blind.
"""
import json
import warnings

import numpy as np
from sklearn.exceptions import ConvergenceWarning
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from scripts.calibrate_neural_channels import development, features, identity, measure
from scripts.evaluate_offline_detector import datasets
from scripts.train_candidates import RAW, ROOT, key


def main():
    train, validation, separation = development()
    caches = [json.loads((ROOT / 'data/processed' / f'{v}_channel_calibration_scores.json').read_text())
              for v in ('small', 'base')]
    def matrix(rows):
        return features(np.array([[c[identity(r[0])] for c in caches] for r in rows]))
    fit_x, held_x = matrix(train), matrix(validation)
    fit_y, held_y = np.array([r[1] for r in train]), np.array([r[1] for r in validation])
    channels = np.array([r[2] for r in validation])
    trials, best = [], None
    warnings.filterwarnings('error', category=ConvergenceWarning)
    for width in (4, 8, 16):
        for alpha in (.1, 1., 10.):
            models = []
            for seed in (42, 91, 123):
                model = make_pipeline(StandardScaler(), MLPClassifier(
                    hidden_layer_sizes=(width,), alpha=alpha, random_state=seed,
                    max_iter=2000, solver='lbfgs', tol=1e-5))
                model.fit(fit_x, fit_y)
                models.append(model)
            probabilities = np.mean([m.predict_proba(held_x)[:, 1] for m in models], axis=0)
            choice = None
            for threshold in np.linspace(.01, .99, 99):
                by_channel = {c: measure(held_y[channels == c], probabilities[channels == c] >= threshold)
                              for c in ('direct_user', 'retrieved_data')}
                rank = (max(m['false_positive_rate'] for m in by_channel.values()) <= .10,
                        np.mean([m['f1'] or 0. for m in by_channel.values()]),
                        np.mean([m['recall'] or 0. for m in by_channel.values()]))
                if choice is None or rank > choice[0]:
                    choice = rank, float(threshold), by_channel
            rank, threshold, by_channel = choice
            trial = dict(width=width, alpha=alpha, threshold=threshold, validation=by_channel)
            trials.append(trial)
            if best is None or rank > best[0]:
                best = rank, models, trial
    _, models, selected = best
    unique = {}
    for row in datasets(RAW):
        unique.setdefault((row[1], key(row[3])), []).append(row)
    regression = [rows[0] for rows in unique.values() if len({r[2] for r in rows}) == 1]
    regression_caches = [json.loads((ROOT / 'models/pretrained' / v / 'regression_scores.json').read_text())
                         for v in ('horizon-small', 'horizon-base-candidate')]
    raw = np.array([[c[identity(r[3])] for c in regression_caches] for r in regression])
    labels = np.array([r[2] for r in regression])
    prediction = np.mean([m.predict_proba(features(raw))[:, 1] for m in models], axis=0) >= selected['threshold']
    training_prediction = np.mean([m.predict_proba(fit_x)[:, 1] for m in models], axis=0) >= selected['threshold']
    report = dict(train_rows=len(train), validation_rows=len(validation), separation=separation,
        selected=selected, trials=trials, training=measure(fit_y, training_prediction),
        regression=measure(labels, prediction),
        baseline=measure(labels, .2 * raw[:, 0] + .8 * raw[:, 1] >= .3551398828625679),
        promoted=False, seeds=[42, 91, 123],
        limitations=['Only a neural fusion head was trained; pretrained encoders remain frozen.',
                     'Regression labels are used for reporting only, not training or hyperparameter selection.',
                     'Development validation has been reused in prior experiments and is not blind.',
                     'Public regression has been examined previously; this does not prove generalization.',
                     'No model promotion or 95% accuracy claim follows automatically from this report.'])
    (ROOT / 'docs/neural_fusion_experiment.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({k: report[k] for k in ('train_rows', 'validation_rows', 'selected', 'training', 'regression', 'baseline')}, indent=2))


if __name__ == '__main__':
    main()
