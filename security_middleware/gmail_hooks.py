"""Configure agent-owned Gmail hooks without storing Gmail credentials."""
import argparse
import json
import re
import sys
from pathlib import Path
from tempfile import NamedTemporaryFile


GROUP = 'prompt-security-gmail'
MATCHER = 'call_mcp_tool|mcp_.*|list_resources|read_resource|run_command'
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z')


def write_json(path, value):
    temporary = None
    try:
        with NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent, delete=False) as handle:
            temporary = Path(handle.name)
            json.dump(value, handle, indent=2)
            handle.write('\n')
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def validate_policy(value):
    required = {'version', 'server', 'read_tools', 'write_tools'}
    if not isinstance(value, dict) or not required <= set(value) or set(value) - required - {'transport', 'test_scope'}:
        raise ValueError('Invalid Gmail policy fields')
    if value.get('transport', 'mcp') not in {'mcp', 'gmail-cli'}:
        raise ValueError('Unknown Gmail transport')
    if 'test_scope' in value:
        from .mail_test_scope import validate_scope
        validate_scope(value['test_scope'])
        if value.get('transport') != 'gmail-cli':
            raise ValueError('Self-mail tests require the official Gmail CLI route')
    if value['version'] != 1 or not isinstance(value['server'], str) or not NAME.fullmatch(value['server']):
        raise ValueError('Provide the exact MCP server name')
    for field in ('read_tools', 'write_tools'):
        names = value[field]
        if not isinstance(names, list) or any(not isinstance(n, str) or not NAME.fullmatch(n) for n in names):
            raise ValueError('Use exact MCP tool names, separated by commas')
        if len(names) != len(set(names)):
            raise ValueError('Duplicate tool names')
    if set(value['read_tools']) & set(value['write_tools']):
        raise ValueError('Read and write tools must be distinct')
    if not value['read_tools'] and not value['write_tools']:
        raise ValueError('Configure at least one tool')
    return value


def load_policy(path):
    return validate_policy(json.loads(path.read_text(encoding='utf-8-sig')))


def configure(policy, policy_path, model_dir, audit_db, hooks_path, executable=None):
    validate_policy(policy)
    model_dir, audit_db = Path(model_dir).resolve(), Path(audit_db).resolve()
    policy_path, hooks_path = Path(policy_path).resolve(), Path(hooks_path).resolve()
    if not (model_dir / 'advisory_profile.json').is_file():
        raise ValueError('Select an installed detector model directory')
    command = [str(executable or sys.executable), '-I', '-X', 'utf8', '-m',
               'security_middleware.antigravity_action_hook', '--policy', str(policy_path),
               '--model-dir', str(model_dir), '--audit-db', str(audit_db)]
    # Host commands run through the Windows command shell. Quote every argument,
    # and reject expansion characters rather than interpreting user-supplied paths.
    if any(any(c in arg for c in '\r\n"%!') for arg in command):
        raise ValueError('Configuration paths cannot contain quotes, line breaks, % or !')
    command = ' '.join('"' + arg + '"' for arg in command)
    existing = json.loads(hooks_path.read_text(encoding='utf-8-sig')) if hooks_path.exists() else {}
    if not isinstance(existing, dict):
        raise ValueError('Antigravity hooks must be a JSON object')
    backup = hooks_path.with_name(hooks_path.name + '.before-prompt-security-gmail')
    if hooks_path.exists() and not backup.exists():
        backup.write_bytes(hooks_path.read_bytes())
    handler = [{'matcher': MATCHER, 'hooks': [{'type': 'command', 'command': command, 'timeout': 180}]}]
    existing[GROUP] = {'enabled': True, 'PreToolUse': handler, 'PostToolUse': handler}
    policy_path.parent.mkdir(parents=True, exist_ok=True)
    write_json(policy_path, policy)
    hooks_path.parent.mkdir(parents=True, exist_ok=True)
    write_json(hooks_path, existing)
    return hooks_path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--server')
    parser.add_argument('--official-gmail', action='store_true')
    parser.add_argument('--read-tools', default='')
    parser.add_argument('--write-tools', default='')
    parser.add_argument('--policy', type=Path, required=True)
    parser.add_argument('--model-dir', type=Path)
    parser.add_argument('--audit-db', type=Path)
    parser.add_argument('--hooks', type=Path, default=Path.home() / '.gemini/config/hooks.json')
    parser.add_argument('--remove', action='store_true')
    args = parser.parse_args()
    try:
        if args.remove:
            if args.hooks.exists():
                existing = json.loads(args.hooks.read_text(encoding='utf-8-sig'))
                existing.pop(GROUP, None)
                write_json(args.hooks, existing)
            args.policy.unlink(missing_ok=True)
            print('Gmail policy disconnected. Agent credentials were not changed.')
            return
        if not args.model_dir or not args.audit_db:
            parser.error('Provide the installed model directory and audit database')
        policy = dict(version=1, server=args.server,
            read_tools=[v.strip() for v in args.read_tools.split(',') if v.strip()],
            write_tools=[v.strip() for v in args.write_tools.split(',') if v.strip()])
        if args.official_gmail:
            policy.update(server='gmail', transport='gmail-cli')
        path = configure(policy, args.policy, args.model_dir, args.audit_db, args.hooks)
        print(f'Gmail policy configured: {path}. Restart Antigravity. '
              'Requires App 2.38.0+ for incoming result screening. Verify a self-addressed test before relying on it.')
    except (ValueError, OSError, TypeError) as error:
        parser.exit(1, f'Gmail policy was not configured: {error}\n')


if __name__ == '__main__':
    main()
