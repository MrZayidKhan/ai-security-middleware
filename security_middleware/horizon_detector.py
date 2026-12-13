"""Optional pinned CPU ONNX detector; never fetch or execute remote model code."""
import hashlib
import json
from pathlib import Path
from time import perf_counter

from .ml_detector import DetectorOutput

REVISION = '2efc2ed5abecd21eb45c2506d231a65d6e392b85'
MAX_INPUT_CHARACTERS = 256_000
CHUNK_CHARACTERS = 20_000
CHUNK_OVERLAP_CHARACTERS = 2_048
CHECKSUMS = {
    'model_quantized.onnx': '61cd0741cdbfcc229e32e1de1392f352736d87d1e8b3c2b67ad9836bb7910d5d',
    'tokenizer.json': '47834a7dbbb0c4324fe9569fe47955241594a9ee539c9e478755d6fbc51e5f46',
}
BASE_REVISION = 'ada120c45cc8b32ef3e692b84f9cb3810bb3ed89'
BASE_CHECKSUMS = {
    'model_quantized.onnx': '2a54630d9292ab0b08f9bceebae997aff1247440128957323af6f4a83f147d59',
    'tokenizer.json': 'd7b0f29200689f4cfd05500ca27aefde6b640efed487b8d9f8f7005beeac61b1',
}


class HorizonDetector:
    """Advisory detector compatible with ContentInspector's Detector protocol.

    Load one instance per service. Keep disabled in production until appropriate
    deployment validation. A flag cannot establish which span can be removed.
    """
    @classmethod
    def from_advisory_profile(cls, model_directory: Path):
        """Load a locally evaluated operating point for the pinned model."""
        profile = json.loads((model_directory/'advisory_profile.json').read_text(encoding='utf-8'))
        variant = profile.get('variant', 'small')
        if variant == 'ensemble':
            from .ensemble_detector import HorizonEnsembleDetector
            return HorizonEnsembleDetector.from_profile(model_directory, profile)
        revision = {'small': REVISION, 'base': BASE_REVISION}.get(variant)
        if revision is None or profile.get('revision') != revision or profile.get('mode') != 'advisory':
            raise ValueError('Profile does not match the pinned advisory model')
        if profile.get('automatic_blocking_approved') is not False:
            raise ValueError('This profile is restricted to advisory operation')
        return cls(model_directory,review_threshold=profile['review_threshold'],
                   high_risk_threshold=profile['high_risk_threshold'],
                   window_tokens=profile['window_tokens'],overlap_tokens=profile['overlap_tokens'],
                   variant=variant)

    def __init__(self, model_directory: Path, review_threshold=.5, high_risk_threshold=.9,
                 window_tokens=512, overlap_tokens=64, variant='small'):
        if variant not in ('small', 'base'):
            raise ValueError('Unsupported Horizon model variant')
        self._revision = REVISION if variant == 'small' else BASE_REVISION
        self._name = 'horizon-small-onnx' if variant == 'small' else 'horizon-base-onnx'
        if not 0 <= review_threshold <= high_risk_threshold <= 1:
            raise ValueError('Invalid detector thresholds')
        if not 128 <= window_tokens <= 8192 or not 0 <= overlap_tokens < window_tokens-2:
            raise ValueError('Invalid token-window configuration')
        self._session = None
        self._error = 'Horizon model unavailable.'
        self.review_threshold = review_threshold
        self.high_risk_threshold = high_risk_threshold
        self.window_tokens = window_tokens
        self.overlap_tokens = overlap_tokens
        try:
            import numpy as np
            import onnxruntime as ort
            from tokenizers import Tokenizer
            for filename, expected in (CHECKSUMS if variant == 'small' else BASE_CHECKSUMS).items():
                with (model_directory/filename).open('rb') as handle:
                    digest = hashlib.sha256()
                    for chunk in iter(lambda: handle.read(1024 * 1024), b''):
                        digest.update(chunk)
                    if digest.hexdigest() != expected:
                        raise ValueError('Model checksum mismatch')
            config = json.loads((model_directory/'config.json').read_text(encoding='utf-8'))
            if config['id2label'] != {'0':'SAFE','1':'INJECTION'}:
                raise ValueError('Unsupported model labels')
            options = ort.SessionOptions()
            options.intra_op_num_threads = 4
            tokenizer = Tokenizer.from_file(str(model_directory/'tokenizer.json'))
            tokenizer.enable_truncation(max_length=window_tokens,stride=overlap_tokens)
            session = ort.InferenceSession(str(model_directory/'model_quantized.onnx'),sess_options=options,providers=['CPUExecutionProvider'])
            self._np, self._tokenizer, self._session = np, tokenizer, session
        except Exception as error:
            self._error = f'Horizon unavailable ({type(error).__name__}).'

    def detect(self, content: str) -> DetectorOutput:
        start = perf_counter()
        try:
            if self._session is None:
                raise RuntimeError(self._error)
            if len(content) > MAX_INPUT_CHARACTERS or not content.strip():
                raise ValueError('Input outside classifier limits')
            probability = 0.0
            input_names = [item.name for item in self._session.get_inputs()]
            for start_index in range(0, len(content), CHUNK_CHARACTERS - CHUNK_OVERLAP_CHARACTERS):
                end_index = start_index + CHUNK_CHARACTERS
                encoded = self._tokenizer.encode(content[start_index:end_index])
                for window in [encoded, *encoded.overflowing]:
                    values = dict(input_ids=window.ids, attention_mask=window.attention_mask,
                                  token_type_ids=window.type_ids)
                    inputs = {name: self._np.array([values[name]], dtype=self._np.int64)
                              for name in input_names}
                    logits = self._session.run(None, inputs)[0][0]
                    exp = self._np.exp(logits - logits.max())
                    score = float((exp / exp.sum())[1])
                    if not self._np.isfinite(score):
                        raise ValueError('Invalid model score')
                    probability = max(probability, score)
                if end_index >= len(content):
                    break
            risk = 'high_risk' if probability >= self.high_risk_threshold else 'suspicious' if probability >= self.review_threshold else 'benign'
            return DetectorOutput(detector_name=getattr(self, '_name', 'horizon-small-onnx'),
                                  version=getattr(self, '_revision', REVISION),risk=risk,
                                  probability=probability,duration_ms=(perf_counter()-start)*1000,
                                  reason='Maximum overlapping token-window score; no span localization or safety guarantee.')
        except Exception as error:
            return DetectorOutput(detector_name=getattr(self, '_name', 'horizon-small-onnx'),
                                  version=getattr(self, '_revision', REVISION),risk='unavailable',
                                  duration_ms=(perf_counter()-start)*1000,
                                  reason=self._error if self._session is None else f'Horizon inference failed ({type(error).__name__}).')
