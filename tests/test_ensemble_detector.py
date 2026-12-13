import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from security_middleware.ensemble_detector import HorizonEnsembleDetector
from security_middleware.horizon_detector import HorizonDetector
from security_middleware.ml_detector import DetectorOutput


def output(probability=None, risk='benign'):
    return DetectorOutput(detector_name='fixture', version='1', probability=probability,
                          risk=risk, duration_ms=0, reason='fixture')


def test_factory_dispatches_ensemble_and_missing_member_fails_closed(tmp_path):
    profile = Path('packaging/horizon_ensemble_profile.json').read_text()
    (tmp_path / 'advisory_profile.json').write_text(profile)
    detector = HorizonDetector.from_advisory_profile(tmp_path)
    assert isinstance(detector, HorizonEnsembleDetector)
    assert detector.detect('Meeting tomorrow.').risk == 'unavailable'


def test_changed_evaluation_settings_are_rejected(tmp_path):
    profile = json.loads(Path('packaging/horizon_ensemble_profile.json').read_text())
    profile['base_weight'] = .5
    with pytest.raises(ValueError):
        HorizonEnsembleDetector.from_profile(tmp_path, profile)


@pytest.mark.parametrize('small,base,risk', [(.9, .01, 'benign'), (.1, .6, 'suspicious'), (1., 1., 'high_risk')])
def test_weights_are_applied_to_scores_before_thresholding(small, base, risk):
    detector = HorizonEnsembleDetector.__new__(HorizonEnsembleDetector)
    detector._members = [Mock(detect=Mock(return_value=output(small))), Mock(detect=Mock(return_value=output(base)))]
    result = detector.detect('Meeting tomorrow.')
    assert result.probability == pytest.approx(.2 * small + .8 * base)
    assert result.risk == risk


def test_a_failed_member_never_falls_back_to_other_member():
    detector = HorizonEnsembleDetector.__new__(HorizonEnsembleDetector)
    detector._members = [Mock(detect=Mock(return_value=output(0))),
                         Mock(detect=Mock(return_value=output(risk='unavailable')))]
    result = detector.detect('Meeting tomorrow.')
    assert result.risk == 'unavailable' and result.probability is None
