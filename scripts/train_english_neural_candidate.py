"""Tune a CPU neural text candidate on development data only."""
import argparse
import json
import unicodedata
from pathlib import Path

import joblib
import numpy as np
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.neural_network import MLPClassifier

from train_candidates import group, load, metrics
from train_indirect_candidate import attacks, build, contexts


def normalize(text):
    return ' '.join(unicodedata.normalize('NFKC', text).casefold().split())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir', required=True, type=Path)
    args = parser.parse_args()
    pools, exclusions = load()
    families = sorted({family for family, _ in attacks('train')})
    validation_families = set(families[::4])
    contexts_by_key = {}
    test_keys = {group(text) for _, text in contexts('test')}
    for category, text in contexts('train'):
        fingerprint = group(text)
        if fingerprint and fingerprint not in test_keys:
            contexts_by_key.setdefault(fingerprint, (category, text))
    ordered = [contexts_by_key[key] for key in sorted(contexts_by_key)]
    payloads = attacks('train')
    direct_validation = pools['validation']
    indirect_validation = build(ordered[::5], [row for row in payloads if row[0] in validation_families])
    train = pools['train'] + build(
        [row for index, row in enumerate(ordered) if index % 5],
        [row for row in payloads if row[0] not in validation_families],
    )
    validation = direct_validation + indirect_validation
    test = build(contexts('test'), attacks('test'))
    blocked = {group(text) for text, _, _ in validation + test}
    blocked.update(group(text) for name, rows in pools.items()
                   if name not in {'train', 'validation'} for text, _, _ in rows)
    labels = {}
    for text, label, _ in train:
        labels.setdefault(group(text), set()).add(label)
    clean = {}
    for row in train:
        fingerprint = group(row[0])
        if fingerprint and fingerprint not in blocked and len(labels[fingerprint]) == 1:
            clean.setdefault(fingerprint, row)
    train = list(clean.values())
    vectorizer = HashingVectorizer(analyzer='char', ngram_range=(3, 5), n_features=4096)

    def features(rows):
        return vectorizer.transform(normalize(text) for text, _, _ in rows)

    x_train, x_validation = features(train), features(validation)
    y = [row[1] for row in train]
    trials = []
    best = None
    boundary = len(direct_validation)
    for width, alpha, epochs in [(32, .001, 8), (32, .01, 16), (64, .001, 16)]:
        model = MLPClassifier(hidden_layer_sizes=(width,), alpha=alpha, max_iter=epochs,
                              batch_size=256, random_state=42)
        model.fit(x_train, y)
        probabilities = model.predict_proba(x_validation)[:, 1]
        train_probabilities = model.predict_proba(x_train)[:, 1]
        for threshold in np.arange(.2, .91, .05):
            direct = metrics(direct_validation, probabilities[:boundary], threshold)
            indirect = metrics(indirect_validation, probabilities[boundary:], threshold)
            rank = (max(direct['false_positive_rate'], indirect['false_positive_rate']) <= .10,
                    (direct['f1'] + indirect['f1']) / 2)
            trial = dict(width=width, alpha=alpha, epochs=epochs, threshold=float(threshold),
                         direct=direct, indirect=indirect)
            trials.append(trial)
            if best is None or rank > best[0]:
                best = rank, model, trial, metrics(train, train_probabilities, threshold)
        print(f'Finished configuration {width=}, {alpha=}, {epochs=}', flush=True)
    _, model, selected, training = best
    threshold = selected['threshold']
    suites = {'bipia_reconstructed': test, 'notinject': pools['notinject'],
              'injecagent_base': pools['injecagent_base'],
              'promptshield': pools['hendzh__PromptShield_test']}
    report = dict(training=training, selected=selected, trials=trials, exclusions=exclusions,
                  promoted=False, evaluation={name: metrics(rows, model.predict_proba(features(rows))[:, 1], threshold)
                                               for name, rows in suites.items()})
    args.output_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(dict(vectorizer=vectorizer, model=model, threshold=threshold),
                args.output_dir / 'candidate.joblib')
    (args.output_dir / 'report.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    print(json.dumps({key: report[key] for key in ('training', 'selected', 'evaluation')}, indent=2))


if __name__ == '__main__':
    main()
