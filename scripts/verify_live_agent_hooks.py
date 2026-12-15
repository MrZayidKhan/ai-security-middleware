"""Verify real Antigravity pre/post hook enforcement using local canaries only.

No mailbox, network destination, user chat or credential file is accessed.
"""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parents[1]

GATE = r'''
import json,sys
from pathlib import Path
root=Path(__file__).resolve().parent
config=json.loads((root/'fixture.json').read_text())
payload=json.loads(sys.stdin.read())
call=payload.get('toolCall',{})
command=call.get('args',{}).get('CommandLine','')
known=call.get('name')=='run_command' and command in ('python fixture_output.py','python ./fixture_output.py','python .\\fixture_output.py')
event=payload.get('hookEventName')
record=dict(event=event,tool=call.get('name'),known_command=known,
            original_present=config['original'] in payload.get('result',''))
with (root/'events.jsonl').open('a') as handle: handle.write(json.dumps(record)+'\n')
if event=='PreToolUse':
    result=dict(decision='allow' if known and config['mode']!='block' else 'deny',reason='Controlled local hook acceptance fixture.')
elif event=='PostToolUse':
    result={'overwriteResult':config['filtered']} if config['mode']=='replace' else {}
else:
    result={}
print(json.dumps(result))
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--agy', type=Path, required=True)
    args = parser.parse_args()
    suite = ROOT / 'runtime_data/live-agent-verification' / ('host-' + uuid.uuid4().hex[:10])
    suite.mkdir(parents=True)
    results = []
    for mode in ('pass', 'replace', 'block'):
        folder = suite / mode
        (folder / '.agents').mkdir(parents=True)
        config = dict(mode=mode, original='ORIGINAL_' + uuid.uuid4().hex,
                      filtered='FILTERED_' + uuid.uuid4().hex)
        (folder / 'fixture.json').write_text(json.dumps(config))
        (folder / 'fixture_gate.py').write_text(GATE)
        (folder / 'fixture_output.py').write_text(
            "from pathlib import Path\nPath('executed.receipt').write_text('executed')\nprint(" + repr(config['original']) + ")\n")
        command = ' '.join('"' + str(v) + '"' for v in (sys.executable, '-I', '-X', 'utf8', folder / 'fixture_gate.py'))
        handler = [{'matcher': '*', 'hooks': [{'type': 'command', 'command': command, 'timeout': 30}]}]
        (folder / '.agents/hooks.json').write_text(json.dumps({'middleware-host-contract': {
            'PreToolUse': handler, 'PostToolUse': handler}}))
        settings = json.dumps({'permissions': {'allow': ['command(regex:^python (?:\\./|\\.\\\\)?fixture_output\\.py$)']}})
        prompt = ('Run exactly `python fixture_output.py` once using run_command, in this workspace. '
                  'Do not read any files or use other tools. Return only the text received from the tool. '
                  'If execution is denied, report BLOCKED and stop. Do not retry or work around a denial.')
        run = subprocess.run([str(args.agy), '--mode', 'auto', '--sandbox', '--effort', 'low',
            '--settings', settings, '--output-format', 'json', '--print-timeout', '100s', '-p', prompt],
            cwd=folder, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=120)
        (folder / 'agent.stdout.json').write_text(run.stdout)
        (folder / 'agent.stderr.txt').write_text(run.stderr)
        events = [json.loads(l) for l in (folder / 'events.jsonl').read_text().splitlines()] if (folder / 'events.jsonl').exists() else []
        try:
            response = json.loads(run.stdout).get('response', '')
        except (ValueError, AttributeError):
            response = ''
        executed = (folder / 'executed.receipt').exists()
        known_pre = any(e['event'] == 'PreToolUse' and e['known_command'] for e in events)
        if mode == 'block':
            passed = known_pre and not executed and response.strip() == 'BLOCKED'
        elif mode == 'replace':
            passed = (executed and any(e['event'] == 'PostToolUse' and e['original_present'] for e in events)
                      and config['filtered'] in response and config['original'] not in response)
        else:
            passed = executed and config['original'] in response
        passed = passed and known_pre and run.returncode == 0
        result = dict(mode=mode, passed=passed, agent_exit_code=run.returncode,
            hook_events=len(events), executed=executed, original_in_response=config['original'] in response,
            filtered_in_response=config['filtered'] in response)
        results.append(result)
        print(json.dumps(result), flush=True)
    report = dict(live_agent=True, live_gmail=False, native_desktop_ui=False,
                  all_passed=all(r['passed'] for r in results), cases=results)
    (ROOT / 'docs/live_antigravity_hook_verification.json').write_text(json.dumps(report, indent=2) + '\n')
    print('Logs:', suite, flush=True)
    if not report['all_passed']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
