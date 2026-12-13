"""Calibrate the frozen Horizon model on BIPIA development contexts."""
import argparse
import hashlib
import json
from pathlib import Path

from scripts.evaluate_offline_detector import datasets, metrics
from scripts.train_candidates import RAW, group
from scripts.train_indirect_candidate import attacks, build, contexts
from security_middleware.horizon_detector import HorizonDetector


def score(detector, rows):
    scores = []
    cache_path = Path("data/processed") / (detector._revision + "_development_scores.json")
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache = json.loads(cache_path.read_text()) if cache_path.exists() else {}
    for index, (text, label, _) in enumerate(rows, 1):
        fingerprint = hashlib.sha256(text.encode()).hexdigest()
        if fingerprint not in cache:
            result = detector.detect(text)
            if result.probability is None:
                raise RuntimeError(result.reason)
            cache[fingerprint] = result.probability
        scores.append((label, cache[fingerprint]))
        if index % 25 == 0:
            cache_path.write_text(json.dumps(cache))
            print(f'Scored {index}/{len(rows)} inputs', flush=True)
    cache_path.write_text(json.dumps(cache))
    return scores


def summarize(rows, threshold):
    return metrics([(label, probability >= threshold, False, 0, False, False)
                    for label, probability in rows])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--model-dir', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--development-only', action='store_true')
    args = parser.parse_args()
    detector = HorizonDetector.from_advisory_profile(args.model_dir)
    regression = list(datasets(RAW))
    excluded = {group(text) for _, _, _, text in regression}
    excluded.update(group(text) for _, text in contexts('test'))
    selected = {}
    for category, text in contexts('train'):
        key = group(text)
        if key and key not in excluded:
            selected.setdefault(key, (category, text))
    ordered = sorted(selected, key=lambda key: hashlib.sha256(key.encode()).digest())
    development = build([selected[key] for key in ordered[:40]], attacks('train'))
    fit = score(detector, development)
    baseline = summarize(fit, detector.review_threshold)
    options = sorted({detector.review_threshold, *(index / 100 for index in range(1, 100))})
    viable = [(threshold, summarize(fit, threshold)) for threshold in options]
    threshold, _ = max(
        (item for item in viable if item[1]['false_positive_rate'] <= baseline['false_positive_rate']),
        key=lambda item: (item[1]['recall'], item[0]),
    )
    print(f'Development threshold selected: {threshold}', flush=True)
    external = {}
    if args.development_only:
        args.output.write_text(json.dumps(dict(revision=detector._revision, threshold=threshold,
            development_default=baseline, development_candidate=summarize(fit, threshold),
            trials=[dict(threshold=t, metrics=m) for t, m in viable], promoted=False), indent=2) + '\n')
        return
    for source in ('InjecAgent base', 'BIPIA clean contexts'):
        rows = [(text, label, source) for name, _, label, text in regression if name == source]
        scored = score(detector, rows)
        external[source] = {'default': summarize(scored, detector.review_threshold),
                            'candidate': summarize(scored, threshold)}
        print(source, external[source], flush=True)
    report = dict(threshold=threshold, development_default=baseline,
                  development_candidate=summarize(fit, threshold), external=external,
                  promoted=False, notes='Detector scores only. Public regression sets were previously examined.')
    args.output.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')


if __name__ == '__main__':
    main()
