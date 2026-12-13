"""Development-selected frozen-model ensembles and exact finite-family audit.

Regression-label optimization is diagnostic only; never promoted to runtime.
"""
import hashlib
import json
import argparse
from pathlib import Path

import numpy as np

from scripts.calibrate_horizon_indirect import score, summarize
from scripts.evaluate_offline_detector import datasets
from scripts.train_candidates import RAW, group, key
from scripts.train_indirect_candidate import attacks, build, contexts
from security_middleware.horizon_detector import HorizonDetector

ROOT = Path(__file__).resolve().parents[1]


def candidates(a, b):
    for index in range(21):
        weight = index / 20
        yield f"base_weight_{weight:.2f}", weight * b + (1 - weight) * a
    yield "minimum", np.minimum(a, b)
    yield "maximum", np.maximum(a, b)


def exact_trials(labels, probabilities):
    """One entry for every distinct >= threshold prediction vector, ties intact."""
    order = np.argsort(-probabilities, kind="stable")
    p, y = probabilities[order], labels[order]
    ends = np.r_[np.flatnonzero(p[:-1] != p[1:]), len(p) - 1]
    tp = np.cumsum(y)[ends]
    fp = ends + 1 - tp
    positives, negatives = int(labels.sum()), int((1 - labels).sum())
    for threshold, true_positive, false_positive in zip(p[ends], tp, fp):
        yield dict(threshold=float(threshold), tp=int(true_positive), fp=int(false_positive),
                   tn=int(negatives-false_positive), fn=int(positives-true_positive))
    yield dict(threshold=float(np.nextafter(p.max(), np.inf)), tp=0, fp=0,
               tn=negatives, fn=positives)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pipeline', action='store_true')
    args = parser.parse_args()
    unique = {}
    for source, channel, label, text in datasets(RAW):
        unique.setdefault((channel, key(text)), []).append((source, channel, label, text))
    regression = [rows[0] for rows in unique.values() if len({r[2] for r in rows}) == 1]
    excluded = {group(r[3]) for r in regression} | {group(t) for _, t in contexts('test')}
    selected = {}
    for category, text in contexts('train'):
        identity = group(text)
        if identity and identity not in excluded:
            selected.setdefault(identity, (category, text))
    ordered = sorted(selected, key=lambda x: hashlib.sha256(x.encode()).digest())
    development = build([selected[x] for x in ordered[:40]], attacks('train'))
    arrays, caches, manifests, detectors = [], [], [], []
    for folder in ('horizon-small', 'horizon-base-candidate'):
        directory = ROOT / 'models/pretrained' / folder
        detector = HorizonDetector.from_advisory_profile(directory)
        detectors.append(detector)
        arrays.append(np.array([p for _, p in score(detector, development)]))
        caches.append(json.loads((directory / 'regression_scores.json').read_text()))
        manifests.append(dict(revision=detector._revision,
            score_cache_sha256=hashlib.sha256((directory / 'regression_scores.json').read_bytes()).hexdigest()))
    labels = np.array([r[1] for r in development])
    options = []
    total_trials = 0
    for name, probabilities in candidates(*arrays):
        trials = list(exact_trials(labels, probabilities))
        total_trials += len(trials)
        for trial in trials:
            if trial['fp'] <= 1:  # Same clean development FPR cap as baseline: 1/40.
                options.append(dict(method=name, **trial))
    chosen = max(options, key=lambda t: (t['tp'], -t['fp'], t['threshold']))
    reg_labels = np.array([r[2] for r in regression])
    reg_arrays = [np.array([cache[hashlib.sha256(r[3].encode()).hexdigest()]
                           for r in regression]) for cache in caches]
    assert all(np.isfinite(a).all() for a in arrays + reg_arrays)
    ceilings, evaluated = [], None
    for name, probabilities in candidates(*reg_arrays):
        trials = list(exact_trials(reg_labels, probabilities))
        best = max(trials, key=lambda t: t['tp'] + t['tn'])
        ceilings.append(dict(method=name, prediction_vectors_examined=len(trials),
                             accuracy=(best['tp'] + best['tn']) / len(regression), **best))
        if name == chosen['method']:
            pairs = list(zip(reg_labels.tolist(), probabilities.tolist()))
            evaluated = summarize(pairs, chosen['threshold'])
    report = dict(development_rows=len(development), regression_rows=len(regression),
                  model_score_manifests=manifests,
                  development_context_sha256=[hashlib.sha256(selected[x][1].encode()).hexdigest()
                                              for x in ordered[:40]],
                  regression_text_sha256=[hashlib.sha256(r[3].encode()).hexdigest() for r in regression],
                  development_trials=total_trials, development_selected=chosen,
                  regression_metrics=evaluated, diagnostic_family_ceilings=ceilings,
                  diagnostic_best=max(ceilings, key=lambda t: t['accuracy']),
                  promoted=False, global_maximum_proven=False,
                  limitations=[
                      'Only 40 independent development contexts; synthetic attacks share payloads.',
                      'Exact ceiling covers 21 convex score weights plus min/max, scalar thresholds only.',
                      'Diagnostic ceilings use regression labels and cannot justify deployment selection.',
                      'Previously inspected public regression is not an independent blind test.',
                      'No claim of a maximum over other models, transformations, or training methods.'])
    path = ROOT / 'docs/horizon_ensemble_experiment.json'
    path.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({k: report[k] for k in ('development_rows', 'regression_rows',
        'development_trials', 'development_selected', 'regression_metrics', 'diagnostic_best')}, indent=2))
    if args.pipeline:
        from types import SimpleNamespace
        from security_middleware.ml_detector import DetectorOutput
        from scripts.evaluate_offline_detector import evaluate

        def detect(text):
            identity = hashlib.sha256(text.encode()).hexdigest()
            values = []
            for cache, detector in zip(caches, detectors):
                if identity in cache:
                    values.append(cache[identity])
                else:
                    output = detector.detect(text)
                    if output.probability is None:
                        return output
                    values.append(output.probability)
            probability = float(dict(candidates(*map(np.array, values)))[chosen['method']])
            risk = ('high_risk' if probability >= .9 else
                    'suspicious' if probability >= chosen['threshold'] else 'benign')
            return DetectorOutput(detector_name='horizon-ensemble-experiment', version='1',
                probability=probability, risk=risk, duration_ms=0,
                reason='Development-selected frozen-model score combination; no span localization.')

        detector = SimpleNamespace(detect=detect, review_threshold=chosen['threshold'],
                                   window_tokens=512, overlap_tokens=64)
        pipeline_report = evaluate(detector, RAW)
        pipeline_report['revision'] = manifests
        pipeline_report['method'] = chosen
        pipeline_report['promoted'] = False
        pipeline_report['limitations'].append('Cached scoring invalidates latency comparisons.')
        (ROOT / 'docs/horizon_ensemble_pipeline.json').write_text(json.dumps(pipeline_report, indent=2) + '\n')
        print('Pipeline', json.dumps(pipeline_report['metrics']['offline']['overall'], indent=2))


if __name__ == '__main__':
    main()
