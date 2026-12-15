"""Evaluate newer pinned Horizon Small weights without changing runtime pins."""
import argparse
import hashlib
import json
import subprocess
from pathlib import Path

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer

from security_middleware.horizon_detector import HorizonDetector
from security_middleware.ml_detector import DetectorOutput
from scripts.evaluate_offline_detector import evaluate
from scripts.train_candidates import ROOT, RAW

REVISION = 'e06f9626dc214338093993e1ac7a6bc687b1a555'
HASHES = {'model_quantized.onnx': '5e4511b71f5010358ea714c3dd829187f3c11f3dbbf7f59bf5746b74ed804ef7',
          'tokenizer.json': 'd7b0f29200689f4cfd05500ca27aefde6b640efed487b8d9f8f7005beeac61b1'}
DEST = ROOT / 'models/pretrained/horizon-small-updated-candidate'


def verify(path, expected):
    with path.open('rb') as stream:
        if hashlib.file_digest(stream, 'sha256').hexdigest() != expected:
            raise ValueError('Updated candidate hash mismatch: ' + path.name)


class Candidate(HorizonDetector):
    def __init__(self):
        # Isolated experiment: production HorizonDetector pins remain unchanged.
        for name, expected in HASHES.items():
            verify(DEST / name, expected)
        config = json.loads((DEST / 'config.json').read_text())
        if config['id2label'] != {'0': 'SAFE', '1': 'INJECTION'}:
            raise ValueError('Unexpected candidate label mapping')
        self._name, self._revision = 'horizon-small-updated-candidate', REVISION
        self.review_threshold, self.high_risk_threshold = .5, .9
        self.window_tokens, self.overlap_tokens = 512, 64
        self._error, self._np = 'Updated candidate unavailable.', np
        self._tokenizer = Tokenizer.from_file(str(DEST / 'tokenizer.json'))
        self._tokenizer.enable_truncation(max_length=512, stride=64)
        options = ort.SessionOptions()
        options.intra_op_num_threads = 4
        self._session = ort.InferenceSession(str(DEST / 'model_quantized.onnx'),
            sess_options=options, providers=['CPUExecutionProvider'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--download', action='store_true')
    parser.add_argument('--ensemble', action='store_true',
                        help='Use the existing fixed 20/80 weights and threshold with the newer Small encoder.')
    args = parser.parse_args()
    DEST.mkdir(parents=True, exist_ok=True)
    if args.download:
        for name in ('config.json', 'README.md', 'LICENSE', 'NOTICE', 'tokenizer.json', 'onnx/model_quantized.onnx'):
            target = DEST / Path(name).name
            if target.exists():
                if target.name in HASHES:
                    verify(target, HASHES[target.name])
                continue
            partial = target.with_suffix(target.suffix + '.partial')
            url = f'https://huggingface.co/Horizon-Labs/prompt-injection-guard-small/resolve/{REVISION}/{name}?download=true'
            subprocess.run(['curl.exe', '--fail', '--silent', '--show-error', '--location',
                '--proto', '=https', '--proto-redir', '=https', '--retry', '2', '--max-time', '600',
                url, '--output', str(partial)], check=True)
            if target.name in HASHES:
                verify(partial, HASHES[target.name])
            partial.replace(target)
            print('Verified download:', target.name, flush=True)
    detector = Candidate()
    if args.ensemble:
        base_directory = ROOT / 'models/pretrained/horizon-base-candidate'
        base = HorizonDetector.from_advisory_profile(base_directory)
        base_cache = json.loads((base_directory / 'regression_scores.json').read_text())
        detector.review_threshold = .3551398828625679
        detector._name = 'updated-small-base-fixed-ensemble-candidate'
        detector._revision = REVISION + '+' + base._revision
    cache_path = ROOT / 'data/processed' / (REVISION + '_regression_scores.json')
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache = json.loads(cache_path.read_text()) if cache_path.exists() else {}
    inference = detector.detect
    count = 0
    def cached(text):
        nonlocal count
        identity = hashlib.sha256(text.encode()).hexdigest()
        if identity not in cache:
            output = inference(text)
            if output.probability is None:
                raise ValueError(output.reason)
            cache[identity] = output.probability
            count += 1
            if count % 25 == 0:
                cache_path.write_text(json.dumps(cache))
                print('New candidate inputs scored:', len(cache), flush=True)
        probability = cache[identity]
        if args.ensemble:
            if identity not in base_cache:
                output = base.detect(text)
                if output.probability is None:
                    raise ValueError(output.reason)
                base_cache[identity] = output.probability
            probability = .2 * probability + .8 * base_cache[identity]
        return DetectorOutput(detector_name=detector._name, version=detector._revision, probability=probability,
            risk='high_risk' if probability >= .9 else 'suspicious' if probability >= detector.review_threshold else 'benign',
            duration_ms=0, reason='Pinned updated-candidate cached score; timings are invalid.')
    detector.detect = cached
    report = evaluate(detector, RAW, max_characters=256_000)
    cache_path.write_text(json.dumps(cache))
    report.update(candidate_revision=detector._revision, fixed_threshold=detector.review_threshold, promoted=False,
                  limitations=['Public regression is diagnostic, not blind.',
                               'Cached-score timing fields do not measure inference latency.',
                               'No regression-label tuning or runtime model change.'])
    filename = 'updated_horizon_fixed_ensemble.json' if args.ensemble else 'updated_horizon_candidate.json'
    (ROOT / 'docs' / filename).write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report['metrics']['offline']['overall'], indent=2))


if __name__ == '__main__':
    main()
