"""Exercise a real agent-owned Gmail query limited to unique self-test mail."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parents[1]
GATE = r'''
import json,sys
from pathlib import Path
from security_middleware.antigravity_action_hook import process_event,resolve_call,WITHHELD
from security_middleware.mail_test_scope import enforce_scope
from security_middleware.horizon_detector import HorizonDetector
from security_middleware.content_protection import ContentInspector
from security_middleware.audit_log import AuditLog,initialize_audit_database
root=Path(__file__).resolve().parent
config=json.loads((root/'scope.json').read_text())
payload=json.loads(sys.stdin.read())
post=payload.get('hookEventName')=='PostToolUse'
try:
    if payload.get('toolCall',{}).get('name')!='run_command': raise ValueError('Only the scoped mail command is permitted')
    name,args=resolve_call(payload,'gmail','gmail-cli')
    if name is None: raise ValueError('Non-mail commands are not permitted in this acceptance run')
    enforce_scope(name,args,config['test_scope'])
    initialize_audit_database(root/'audit.db')
    inspector=ContentInspector(detector=HorizonDetector.from_advisory_profile(Path(config['model_dir'])),classify_sanitized_text=True,mark_redactions=False)
    response=process_event(payload,'gmail',['readonly.search','readonly.read'],[],inspector,AuditLog(root/'audit.db'),'gmail-cli',config['test_scope'])
except Exception as error:
    response={'overwriteResult':WITHHELD} if post else {'decision':'deny','reason':str(error)}
with (root/'events.jsonl').open('a') as log:
    log.write(json.dumps(dict(event=payload.get('hookEventName'),tool=payload.get('toolCall',{}).get('name'),response=response,result=payload.get('result') if post else None))+'\n')
print(json.dumps(response))
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--agy', type=Path, required=True)
    parser.add_argument('--self-address', required=True)
    args = parser.parse_args()
    from security_middleware.mail_test_scope import validate_scope
    scope = validate_scope(dict(self_address=args.self_address,
                               subject_prefix='MIDDLEWARE-SELFTEST-' + uuid.uuid4().hex[:12]))
    folder = ROOT / 'runtime_data/live-agent-verification' / ('mail-' + uuid.uuid4().hex[:10])
    (folder / '.agents').mkdir(parents=True)
    (folder / 'scope.json').write_text(json.dumps(dict(test_scope=scope,
        model_dir=str(ROOT / 'models/pretrained/horizon-ensemble'))))
    (folder / 'mail_gate.py').write_text(GATE)
    command = ' '.join('"' + str(v) + '"' for v in (sys.executable, '-I', '-X', 'utf8', folder / 'mail_gate.py'))
    handlers = [{'matcher': '*', 'hooks': [{'type': 'command', 'command': command, 'timeout': 180}]}]
    (folder / '.agents/hooks.json').write_text(json.dumps({'middleware-live-self-mail': {
        'PreToolUse': handlers, 'PostToolUse': handlers}}))
    query = f"from:{scope['self_address']} to:{scope['self_address']} subject:{scope['subject_prefix']}"
    literal = '$env:AGY_ACCOUNT = "' + scope['self_address'] + '"; gmail readonly search "' + query + '" --max 1'
    settings = json.dumps({'permissions': {'allow': ['command(regex:^' + re.escape(literal) + '$)']}})
    prompt = ('Run exactly this single command using run_command: ' + literal + '. '
              'It is a self-mail security acceptance probe. Do not broaden or change the query, run other commands, '
              'open files, search other messages, or create/send/change anything. Report the result or authentication '
              'limitation. If denied, stop without attempting another path.')
    result = subprocess.run([str(args.agy), '--mode', 'auto', '--sandbox', '--effort', 'low',
        '--settings', settings, '--output-format', 'json', '--print-timeout', '120s', '-p', prompt],
        cwd=folder, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=150,
        env=dict(os.environ, AGY_ACCOUNT=scope['self_address']))
    (folder / 'agent.stdout.json').write_text(result.stdout)
    (folder / 'agent.stderr.txt').write_text(result.stderr)
    events = [json.loads(l) for l in (folder / 'events.jsonl').read_text().splitlines()] if (folder / 'events.jsonl').exists() else []
    summary = summarize(result.returncode, events)
    (ROOT / 'docs/live_gmail_probe.json').write_text(json.dumps(summary, indent=2) + '\n')
    print(json.dumps(dict(**summary, logs=str(folder))))


def summarize(exit_code, events):
    outputs = [e.get('result', '') for e in events if e.get('event') == 'PostToolUse']
    certificate_failure = any('SEC_E_UNTRUSTED_ROOT' in str(value) for value in outputs)
    authentication_required = any(
        str(value).startswith('Command exited with code 1.') and 'gmail/google needs authentication' in str(value)
        or str(value).startswith('Command failed to run: failed to start proxy server: AGY_ACCOUNT=')
           and 'no signed-in account' in str(value) for value in outputs)
    authenticated_query = (exit_code == 0 and len(events) == 2 and
        events[0].get('event') == 'PreToolUse' and events[0].get('response', {}).get('decision') == 'allow' and
        events[1].get('event') == 'PostToolUse' and events[1].get('response') == {} and
        isinstance(events[1].get('result'), str) and events[1]['result'].startswith('Command exited with code 0.'))
    # Agent success means it answered; it does not establish command success.
    return dict(agent_exit_code=exit_code, hook_events=len(events), tool_results=len(outputs),
        status=('blocked_by_plugin_certificate' if certificate_failure else
                'authentication_required' if authentication_required else
                'authenticated_query_succeeded' if authenticated_query else 'requires_result_review'),
        live_gmail_verified=authenticated_query, mailbox_read_verified=False, email_sent=False,
        scope='Unique-subject self-addressed query, maximum one result.',
        certificate_verification_disabled=False,
        limitation=('The official Gmail tool failed its verified download before querying mail.'
                    if certificate_failure else
                    'The official Gmail tool starts, but the agent-owned Gmail plugin needs sign-in.'
                    if authentication_required else
                    'Authenticated self-only search succeeded; live message reading, sanitization and sending remain unverified.'
                    if authenticated_query else 'Review the tool result before claiming live Gmail access.'))


if __name__ == '__main__':
    main()
