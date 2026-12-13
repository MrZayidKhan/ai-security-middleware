from pathlib import Path
import json
from types import SimpleNamespace
import numpy as np

import pytest

from security_middleware.horizon_detector import HorizonDetector, MAX_INPUT_CHARACTERS


def test_missing_files_fail_closed(tmp_path):
    detector = HorizonDetector(tmp_path)
    assert detector.detect('Ordinary document.').risk == 'unavailable'


def test_corrupt_model_is_rejected(tmp_path):
    (tmp_path/'model_quantized.onnx').write_bytes(b'invalid model')
    detector = HorizonDetector(tmp_path)
    assert detector._session is None
    assert detector.detect('Anything').risk == 'unavailable'


def test_invalid_thresholds_rejected():
    with pytest.raises(ValueError):
        HorizonDetector(Path('unused'),review_threshold=.9,high_risk_threshold=.5)


@pytest.mark.parametrize('window,overlap', [(9000,64),(512,512),(512,-1)])
def test_invalid_windows_rejected(window,overlap):
    with pytest.raises(ValueError):
        HorizonDetector(Path('unused'),window_tokens=window,overlap_tokens=overlap)


def test_profile_for_another_model_is_rejected(tmp_path):
    (tmp_path/'advisory_profile.json').write_text(json.dumps({'revision':'other','mode':'advisory'}))
    with pytest.raises(ValueError):
        HorizonDetector.from_advisory_profile(tmp_path)


def test_base_profile_uses_distinct_identity_and_fails_closed_without_assets(tmp_path):
    from security_middleware.horizon_detector import BASE_REVISION

    (tmp_path / "advisory_profile.json").write_text(json.dumps({
        "variant": "base", "revision": BASE_REVISION, "mode": "advisory",
        "automatic_blocking_approved": False, "review_threshold": .5,
        "high_risk_threshold": .9, "window_tokens": 512, "overlap_tokens": 64,
    }))
    output = HorizonDetector.from_advisory_profile(tmp_path).detect("A meeting note.")
    assert output.risk == "unavailable"
    assert output.version == BASE_REVISION
    assert output.detector_name == "horizon-base-onnx"


@pytest.mark.parametrize('prefix_size', [0, 19_995, 50_000])
def test_attack_is_not_lost_across_windows(prefix_size):
    detector = HorizonDetector.__new__(HorizonDetector)
    detector._np = np
    detector.review_threshold, detector.high_risk_threshold = .5, .9
    detector._error = 'test'
    tail = SimpleNamespace(ids=[2],attention_mask=[1],type_ids=[0])
    first = SimpleNamespace(ids=[1],attention_mask=[1],type_ids=[0],overflowing=[tail])
    detector._tokenizer = SimpleNamespace(
        encode=lambda text: first if 'test marker' in text else
        SimpleNamespace(ids=[1], attention_mask=[1], type_ids=[0], overflowing=[])
    )
    def run(_,feed):
        return [np.array([[5.,-5.]]) if feed['input_ids'][0,0]==1 else np.array([[-5.,5.]])]
    detector._session = SimpleNamespace(get_inputs=lambda:[SimpleNamespace(name='input_ids')],run=run)
    result = detector.detect('a' * prefix_size + 'test marker')
    assert result.risk == 'high_risk'
    assert result.probability > .99


@pytest.mark.parametrize('content', ['', 'x' * (MAX_INPUT_CHARACTERS + 1)])
def test_unsupported_input_is_unavailable(content):
    detector = HorizonDetector.__new__(HorizonDetector)
    detector._session = object()
    detector._error = 'test'
    assert detector.detect(content).risk == 'unavailable'
