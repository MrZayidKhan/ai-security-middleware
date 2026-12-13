"""Pinned, development-selected small/base neural ensemble, evaluated in English."""
from pathlib import Path
from time import perf_counter

from .horizon_detector import BASE_REVISION, REVISION, HorizonDetector, MAX_INPUT_CHARACTERS
from .ml_detector import DetectorOutput

ENSEMBLE_REVISION = 'horizon-small-base-dev-20261213-v1'
BASE_WEIGHT = 0.8
REVIEW_THRESHOLD = 0.3551398828625679
HIGH_RISK_THRESHOLD = 0.9


class HorizonEnsembleDetector:
    """A whole-text risk signal; rules still own span removal and hard blocks."""
    _name = 'horizon-small-base-ensemble-onnx'
    _revision = ENSEMBLE_REVISION
    review_threshold = REVIEW_THRESHOLD
    high_risk_threshold = HIGH_RISK_THRESHOLD
    window_tokens = 512
    overlap_tokens = 64

    @classmethod
    def from_profile(cls, directory: Path, profile: dict):
        expected = dict(variant='ensemble', revision=ENSEMBLE_REVISION, mode='advisory',
            automatic_blocking_approved=False, base_weight=BASE_WEIGHT,
            review_threshold=REVIEW_THRESHOLD, high_risk_threshold=HIGH_RISK_THRESHOLD,
            window_tokens=512, overlap_tokens=64,
            small_revision=REVISION, base_revision=BASE_REVISION)
        if profile != expected:
            raise ValueError('Profile does not match the evaluated neural ensemble')
        return cls(directory)

    def __init__(self, directory: Path):
        self._members = [HorizonDetector(directory / 'small', variant='small'),
                         HorizonDetector(directory / 'base', variant='base')]

    def detect(self, content: str) -> DetectorOutput:
        start = perf_counter()
        try:
            if not content.strip() or len(content) > MAX_INPUT_CHARACTERS:
                raise ValueError('Input outside classifier limits')
            outputs = [member.detect(content) for member in self._members]
            if any(o.risk == 'unavailable' or o.probability is None for o in outputs):
                raise RuntimeError('Both pinned neural models are required')
            probability = (1 - BASE_WEIGHT) * outputs[0].probability + BASE_WEIGHT * outputs[1].probability
            risk = ('high_risk' if probability >= self.high_risk_threshold else
                    'suspicious' if probability >= self.review_threshold else 'benign')
            return DetectorOutput(detector_name=self._name, version=self._revision, risk=risk,
                probability=probability, duration_ms=(perf_counter() - start) * 1000,
                reason='Development-selected 20% small / 80% base neural scores. '
                       'Maximum overlapping token-window scores; no span localization or safety guarantee.')
        except Exception:
            return DetectorOutput(detector_name=self._name, version=self._revision, risk='unavailable',
                duration_ms=(perf_counter() - start) * 1000,
                reason='Neural ensemble unavailable or input outside its limits. Nothing is certified safe.')
