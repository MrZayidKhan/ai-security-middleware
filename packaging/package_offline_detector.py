"""Package local, reviewed detector files and a Windows wheelhouse for offline installation."""

import argparse
import hashlib
import json
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MODEL_HASHES = {
    'model_quantized.onnx': '61cd0741cdbfcc229e32e1de1392f352736d87d1e8b3c2b67ad9836bb7910d5d',
    'tokenizer.json': '47834a7dbbb0c4324fe9569fe47955241594a9ee539c9e478755d6fbc51e5f46',
    'NOTICE': '5ffe2383027c7510933df2e7055440edde8c96b67b7a58fb477f9632c72b9c14',
}
BASE_HASHES = {
    'model_quantized.onnx': '2a54630d9292ab0b08f9bceebae997aff1247440128957323af6f4a83f147d59',
    'tokenizer.json': 'd7b0f29200689f4cfd05500ca27aefde6b640efed487b8d9f8f7005beeac61b1',
}


def model_entries(model_dir: Path):
    """Return only release assets, excluding evaluation caches and extra files."""
    profile = json.loads((model_dir / 'advisory_profile.json').read_text(encoding='utf-8'))
    if profile.get('variant') != 'ensemble':
        raise ValueError('Release packaging requires the evaluated neural ensemble profile')
    expected = json.loads((ROOT / 'packaging/horizon_ensemble_profile.json').read_text())
    if profile != expected:
        raise ValueError('Ensemble settings differ from the evaluated release profile')
    yield model_dir / 'advisory_profile.json', 'advisory_profile.json', None
    for variant, hashes in (('small', MODEL_HASHES), ('base', BASE_HASHES)):
        for name in ('model_quantized.onnx', 'tokenizer.json', 'config.json', 'LICENSE', 'NOTICE', 'README.md'):
            yield model_dir / variant / name, f'{variant}/{name}', hashes.get(name)


def package(model_dir: Path, wheelhouse: Path, output: Path, python_version: str = '3.13',
            *, dashboard: Path) -> None:
    if not dashboard.is_file() or dashboard.stat().st_size == 0:
        raise ValueError('Supply a built Windows dashboard executable')
    model_files = list(model_entries(model_dir))
    for file, relative, expected in model_files:
        if not file.is_file():
            raise ValueError(f'Missing required model file: {file.name}')
        if expected:
            with file.open('rb') as stream:
                actual = hashlib.file_digest(stream, 'sha256').hexdigest()
            if actual != expected:
                raise ValueError(f'Model checksum mismatch: {file.name}')
    wheels = sorted(wheelhouse.glob('*.whl'))
    for distribution in ('ai_security_middleware', 'onnxruntime', 'tokenizers', 'numpy',
                         'fastapi', 'uvicorn'):
        if not any(file.name.lower().startswith(distribution + '-') for file in wheels):
            raise ValueError(f'Wheelhouse is missing a {distribution} wheel')
    if output.suffix.lower() != '.zip' or output.exists():
        raise ValueError('Output must be a new .zip file')
    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output, 'x', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as bundle:
        bundle.writestr('python-version.txt', python_version)
        bundle.write(ROOT / 'README.md', 'README.md')
        bundle.write(ROOT / 'rust-dashboard' / 'README.md', 'DASHBOARD_README.md')
        bundle.write(ROOT / 'packaging' / 'OFFLINE_DETECTOR.md', 'OFFLINE_DETECTOR.md')
        for name in ('Setup.cmd', 'setup_detector.ps1', 'Configure Workspace Hooks.cmd', 'Open Dashboard.cmd',
                     'Open Sanitizer.cmd', 'Open Protected Agent.cmd', 'Uninstall.cmd', 'uninstall_detector.py',
                     'Install Antigravity Panel.cmd', 'install_antigravity_panel.ps1', 'find_agy.ps1'):
            bundle.write(ROOT / 'packaging' / name, name)
        for name in ('plugin.json', 'protected-send.html', 'README.md', 'mcp_config.json.example'):
            bundle.write(ROOT / 'integrations' / 'antigravity' / name, f'antigravity-panel/{name}')
        bundle.write(dashboard, 'security-dashboard.exe')
        for file, relative, _ in model_files:
            bundle.write(file, f'model/{relative}')
        for file in wheels:
            bundle.write(file, f'wheels/{file.name}', compress_type=zipfile.ZIP_STORED)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--model-dir', required=True, type=Path)
    parser.add_argument('--wheelhouse', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--dashboard', required=True, type=Path)
    parser.add_argument('--python-version', choices=('3.13', '3.14'), default='3.13')
    args = parser.parse_args()
    try:
        package(args.model_dir, args.wheelhouse, args.output, args.python_version, dashboard=args.dashboard)
    except ValueError as error:
        parser.error(str(error))
    print(args.output)


if __name__ == '__main__':
    main()
