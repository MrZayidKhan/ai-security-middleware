"""Stage the pinned neural ensemble using local assets or explicit downloads."""
import argparse
import hashlib
import shutil
from pathlib import Path
from urllib.request import urlopen

from package_offline_detector import ROOT, model_entries

REVISIONS = {'small': '2efc2ed5abecd21eb45c2506d231a65d6e392b85',
             'base': 'ada120c45cc8b32ef3e692b84f9cb3810bb3ed89'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--small-dir', type=Path)
    parser.add_argument('--base-dir', type=Path)
    parser.add_argument('--download', action='store_true')
    args = parser.parse_args()
    if args.output.exists():
        parser.error('Choose a new staging directory')
    args.output.mkdir(parents=True)
    shutil.copyfile(ROOT / 'packaging/horizon_ensemble_profile.json', args.output / 'advisory_profile.json')
    for variant, source in (('small', args.small_dir), ('base', args.base_dir)):
        destination = args.output / variant
        destination.mkdir()
        for name in ('model_quantized.onnx', 'tokenizer.json', 'config.json', 'LICENSE', 'NOTICE', 'README.md'):
            target = destination / name
            if source is not None:
                shutil.copyfile(source / name, target)
            elif args.download:
                path = 'onnx/' + name if name.endswith('.onnx') else name
                # Small's NOTICE was added after its pinned model revision.
                revision = 'main' if variant == 'small' and name == 'NOTICE' else REVISIONS[variant]
                url = f'https://huggingface.co/Horizon-Labs/prompt-injection-guard-{variant}/resolve/{revision}/{path}'
                with urlopen(url, timeout=120) as response, target.open('wb') as handle:
                    shutil.copyfileobj(response, handle)
            else:
                parser.error('Supply both local asset directories or --download')
        print(f'Staged {variant}', flush=True)
    for file, relative, expected in model_entries(args.output):
        if not file.is_file() or not file.stat().st_size:
            raise ValueError(f'Missing ensemble asset: {relative}')
        if expected:
            with file.open('rb') as handle:
                if hashlib.file_digest(handle, 'sha256').hexdigest() != expected:
                    raise ValueError(f'Checksum mismatch: {relative}')
    print(f'Ensemble assets verified: {args.output}')


if __name__ == '__main__':
    main()
