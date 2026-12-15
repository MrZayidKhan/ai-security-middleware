"""Fit confidence calibration on frozen neural scores, with held-out contexts.

No lexical classifier or evaluation-label fitting. Existing regression results
are diagnostic; they are not an independent blind evaluation.
"""
import hashlib
import json

import numpy as np
from sklearn.linear_model import LogisticRegression

from scripts.train_candidates import RAW, ROOT, group, load
from scripts.train_indirect_candidate import contexts, attacks, build
from scripts.evaluate_offline_detector import datasets, metrics
from security_middleware.horizon_detector import HorizonDetector


def identity(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def measure(labels, predicted):
    return metrics([(int(y), bool(p), False, 0, False, False) for y, p in zip(labels, predicted)])


def features(scores):
    clipped = np.clip(scores, 1e-6, 1 - 1e-6)
    return np.log(clipped / (1 - clipped))


def development():
    pools, _ = load()
    blocked = {group(text) for _, _, _, text in datasets(RAW)}
    blocked.update(group(text) for _, text in contexts('test'))
    direct = {}
    for split, per_source_class in (('train', 80), ('validation', 64)):
        rows = [r for r in pools[split] if group(r[0]) not in blocked and len(r[0]) <= 256_000]
        ordered = sorted(rows, key=lambda r: identity(r[0]))
        counts, selected = {}, []
        for text, label, source in ordered:
            k = (source, label)
            if counts.get(k, 0) < per_source_class:
                selected.append((text, label, 'direct_user'))
                counts[k] = counts.get(k, 0) + 1
        direct[split] = selected
        blocked.update(group(t) for t, _, _ in selected)
    unique = {group(text): (task, text) for task, text in contexts('train')
              if group(text) not in blocked and len(text) <= 200_000}
    ordered = sorted(unique, key=lambda s: hashlib.sha256(s.encode()).digest())[:120]
    families = sorted({f for f, _ in attacks('train')})
    held_families = set(families[::4])
    fit_contexts = [unique[k] for i, k in enumerate(ordered) if i % 5]
    val_contexts = [unique[k] for i, k in enumerate(ordered) if not i % 5]
    fit_attacks = [(f, a) for f, a in attacks('train') if f not in held_families]
    val_attacks = [(f, a) for f, a in attacks('train') if f in held_families]
    train = direct['train'] + [(t, y, 'retrieved_data') for t, y, _ in build(fit_contexts, fit_attacks)]
    validation = direct['validation'] + [(t, y, 'retrieved_data') for t, y, _ in build(val_contexts, val_attacks)]
    assert not {group(t) for t, _, _ in train} & {group(t) for t, _, _ in validation}
    return train, validation, dict(train_contexts=len(fit_contexts), validation_contexts=len(val_contexts),
                                  held_out_attack_families=sorted(held_families))


def score(rows):
    result = []
    for variant, folder in (('small', 'horizon-small'), ('base', 'horizon-base-candidate')):
        detector = HorizonDetector(ROOT / 'models/pretrained' / folder, variant=variant)
        cache_path = ROOT / 'data/processed' / (variant + '_channel_calibration_scores.json')
        cache = json.loads(cache_path.read_text()) if cache_path.exists() else {}
        old = ROOT / 'data/processed' / (detector._revision + '_development_scores.json')
        if old.exists():
            cache.update(json.loads(old.read_text()))
        values = []
        for i, (text, _, _) in enumerate(rows, 1):
            k = identity(text)
            if k not in cache:
                output = detector.detect(text)
                if output.probability is None:
                    raise ValueError(output.reason)
                cache[k] = output.probability
            values.append(cache[k])
            if i % 25 == 0:
                cache_path.write_text(json.dumps(cache))
                print(f'{variant}: {i}/{len(rows)}', flush=True)
        cache_path.write_text(json.dumps(cache))
        result.append(values)
    return np.array(result).T


def main():
    train, validation, separation = development()
    (ROOT / 'runtime_data/channel_calibration_manifest.json').write_text(json.dumps(dict(
        train_rows=len(train), validation_rows=len(validation), **separation), indent=2))
    probabilities = score(train + validation)
    x_train, x_validation = features(probabilities[:len(train)]), features(probabilities[len(train):])
    y_train, y_val = np.array([r[1] for r in train]), np.array([r[1] for r in validation])
    c_train, c_val = np.array([r[2] for r in train]), np.array([r[2] for r in validation])
    selected, trials = {}, []
    for channel in ('direct_user', 'retrieved_data'):
        fit, held = c_train == channel, c_val == channel
        for penalty in (.01, .1, 1., 10.):
            model = LogisticRegression(C=penalty, class_weight='balanced', random_state=42, max_iter=1000)
            model.fit(x_train[fit], y_train[fit])
            p = model.predict_proba(x_validation[held])[:, 1]
            for threshold in np.linspace(.05, .95, 91):
                m = measure(y_val[held], p >= threshold)
                rank = (m['false_positive_rate'] <= .05, m['f1'] or 0., m['precision'] or 0.)
                item = dict(channel=channel, C=penalty, threshold=float(threshold), validation=m,
                    coefficients=model.coef_[0].tolist(), intercept=float(model.intercept_[0]))
                trials.append(item)
                if channel not in selected or rank > selected[channel][0]:
                    selected[channel] = (rank, item, model)
    # Preserve exactly the established evaluator's text deduplication policy.
    from scripts.train_candidates import key
    unique = {}
    for source, channel, label, text in datasets(RAW):
        unique.setdefault((channel, key(text)), []).append((source, channel, label, text))
    regression = [v[0] for v in unique.values() if len({r[2] for r in v}) == 1]
    caches = [json.loads((ROOT / 'models/pretrained' / folder / 'regression_scores.json').read_text())
              for folder in ('horizon-small', 'horizon-base-candidate')]
    raw = np.array([[cache[identity(r[3])] for cache in caches] for r in regression])
    x = features(raw)
    labels = np.array([r[2] for r in regression])
    channel = np.array([r[1] for r in regression])
    predicted = np.zeros(len(regression), dtype=bool)
    for name, (_, item, model) in selected.items():
        mask = channel == name
        predicted[mask] = model.predict_proba(x[mask])[:, 1] >= item['threshold']
        item['training'] = measure(y_train[c_train == name],
            model.predict_proba(x_train[c_train == name])[:, 1] >= item['threshold'])
    report = dict(train_rows=len(train), validation_rows=len(validation), separation=separation,
        selected={name: item for name, (_, item, _) in selected.items()},
        trial_count=len(trials), regression=measure(labels, predicted),
        baseline=measure(labels, .2 * raw[:, 0] + .8 * raw[:, 1] >= .3551398828625679),
        regression_by_channel={name: measure(labels[channel == name], predicted[channel == name])
                               for name in ('direct_user', 'retrieved_data')}, promoted=False,
        limitations=['Frozen neural scores, not a lexical or TF-IDF classifier.',
                     'No regression labels used for fitting or selecting settings.',
                     'Public regression has been examined previously and is not a blind test.',
                     'Source/template separation does not prove semantic deduplication or fairness.',
                     'Channel selection requires correctly assigned application metadata.',
                     'Only confidence calibration is trained; pretrained neural weights remain frozen.'])
    (ROOT / 'docs/neural_channel_calibration.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({k: report[k] for k in ('train_rows', 'validation_rows', 'selected', 'regression', 'baseline')}, indent=2))


if __name__ == '__main__':
    main()
