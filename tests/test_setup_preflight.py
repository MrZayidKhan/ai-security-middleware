"""Exercise the real Windows setup preflight without installing dependencies."""
import json
from pathlib import Path
import shutil
import subprocess

import pytest


@pytest.mark.parametrize('variant,missing', [('ensemble', None), ('small', None),
                                          ('ensemble', 'base/model_quantized.onnx')])
def test_setup_validates_selected_model_layout_before_dependency_install(tmp_path, variant, missing):
    powershell = shutil.which('powershell.exe')
    if powershell is None:
        pytest.skip('Windows setup test requires Windows PowerShell')
    setup = tmp_path / 'setup_detector.ps1'
    shutil.copyfile(Path(__file__).resolve().parents[1] / 'packaging/setup_detector.ps1', setup)
    model = tmp_path / 'model'
    model.mkdir()
    (model / 'advisory_profile.json').write_text(json.dumps({'variant': variant}))
    members = ('small', 'base') if variant == 'ensemble' else ('',)
    for member in members:
        folder = model / member
        folder.mkdir(exist_ok=True)
        for name in ('model_quantized.onnx', 'tokenizer.json', 'config.json'):
            (folder / name).touch()
    if missing:
        (model / missing).unlink()
    # No wheelhouse is supplied: a valid layout must reach that next check,
    # while a missing member must fail before Python or pip is invoked.
    result = subprocess.run([powershell, '-NoProfile', '-ExecutionPolicy', 'Bypass',
                             '-File', str(setup), '-Acp'], capture_output=True, text=True, timeout=20)
    assert result.returncode == 1
    if missing:
        assert f'Missing model file {missing}' in result.stdout
    else:
        assert 'Setup failed: Extract the entire setup ZIP' in result.stdout
        assert 'Missing model file' not in result.stdout

