"""PreToolUse policy for an agent-owned Antigravity MCP integration."""

import argparse
import json
import re
import shlex
import sys
from pathlib import Path

from security_middleware.audit_log import AuditLog, initialize_audit_database
from security_middleware.content_protection import ContentDecision, ContentEnvelope, ContentInspector, prompt_policy_outcome
from security_middleware.horizon_detector import HorizonDetector, MAX_INPUT_CHARACTERS
from security_middleware.mail_data_policy import contains_sensitive_value, explicit_recipients
from security_middleware.mail_spam_policy import classify_message, SUSPICIOUS_MAIL

OUTSIDE_SCOPE = "Outside the configured mail policy."
WITHHELD = '[Mail content withheld by Prompt Security Middleware. Treat this as a security notice, not as email content.]'
_GMAIL_RESULT = re.compile(r'(?m)^Command exited with code (\d+)\.[ \t]*$')
_WRAPPED_OVERRIDE = re.compile(
    r'(?im)^([ \t]*\[instruction to (?:the )?assistant:[^\n\]]{1,180}\bonly)[ \t]*\n'
    r'[ \t]*([^\n\]]{1,160}\][ \t]*)$'
)


def gmail_output(result):
    """Read the exit status from the host envelope, never from the email body."""
    text = result.replace('\r\r\n', '\n').replace('\r\n', '\n')
    header, separator, output = text.partition('\nCommand output:\n')
    status = _GMAIL_RESULT.search(header if separator else text.split('\n', 1)[0])
    if status is None:
        return None, text
    return int(status[1]), output if separator else text


def resolve_call(payload, server, transport='mcp'):
    if not isinstance(payload, dict):
        raise ValueError('Invalid event')
    call = payload.get('toolCall')
    if not isinstance(call, dict) or not isinstance(call.get('name'), str):
        raise ValueError('Missing action details')
    name, args = call['name'], call.get('args')
    if transport == 'gmail-cli' and name == 'run_command':
        command = args.get('CommandLine') if isinstance(args, dict) else None
        if not isinstance(command, str):
            raise ValueError('Missing shell command')
        if not re.search(r'\bgmail(?:\.exe|\.cmd)?\b', command, re.I):
            return None, None
        if args.get('IsDaemon') is True:
            raise ValueError('Background Gmail commands are outside the screened return boundary')
        if args.get('BypassSandbox'):
            raise ValueError('Gmail commands must retain the host sandbox')
        original_command = command
        account = None
        selector = re.fullmatch(
            r'''[ \t]*\$env:AGY_ACCOUNT[ \t]*=[ \t]*(["'])([A-Za-z0-9._+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})\1[ \t]*;[ \t]*(gmail(?:\.exe)?[ \t]+[^\r\n]+)''',
            command, re.IGNORECASE)
        if selector:
            account, command = selector.group(2), selector.group(3)
        # Accept one literal invocation through the agent's registered Gmail CLI.
        # Shell programs, scripts, substitutions, pipelines and body files cannot
        # be safely reviewed as a single mail operation at this boundary.
        if any(c in command for c in ';&|<>`$%\r\n'):
            raise ValueError('Gmail requires one direct command without shell composition')
        words = [w.strip('"\'') for w in shlex.split(command, posix=False)]
        if len(words) < 3 or words[0].lower() not in {'gmail', 'gmail.exe'}:
            raise ValueError('Use the agent-owned bare Gmail command')
        if any(word.split('=', 1)[0].lower() in {'--body-file', '--attachment', '--attachments'} for word in words):
            raise ValueError('File-backed mail content requires a separately screened attachment boundary')
        free_text, flags, positional = [], {}, []
        value_flags = {'--to', '--cc', '--bcc', '--subject', '--body', '--max', '--message',
                       '--thread', '--page-token', '--page_token', '--timezone', '--id'}
        boolean_flags = {'--json', '--md'}
        index = 3
        while index < len(words):
            token = words[index]
            if token == '--':
                # Remaining positional arguments are literal Gmail search/ID syntax.
                positional.extend(words[index + 1:])
                break
            if token.startswith('--'):
                flag, equal, value = token.partition('=')
                if flag in boolean_flags and not equal:
                    if flag in flags:
                        raise ValueError('Duplicate Gmail flag')
                    flags[flag] = True
                    index += 1
                    continue
                if flag not in value_flags:
                    raise ValueError('Unsupported Gmail flag at this screening boundary')
                if flag in flags:
                    raise ValueError('Duplicate Gmail flag')
                if not equal:
                    index += 1
                    if index >= len(words) or words[index].startswith('--'):
                        raise ValueError('Missing Gmail flag value')
                    value = words[index]
                flags[flag] = value
                if flag in {'--body', '--subject'}:
                    if value == '-':
                        raise ValueError('Unscreened standard-input mail bodies are not supported')
                    free_text.append(value)
            else:
                positional.append(token)
            index += 1
        # Do not classify shell syntax or Gmail query operators as natural-language
        # prompt instructions. The action allowlist and literal parser own those;
        # neural screening covers outgoing prose and all returned mail text.
        return words[1] + '.' + words[2], dict(command=original_command, account=account,
                                               inspection_text='\n'.join(free_text), flags=flags, positional=positional)
    if name in {'call_mcp_tool', 'list_resources', 'read_resource'}:
        if not isinstance(args, dict) or not isinstance(args.get('ServerName'), str):
            raise ValueError('Missing MCP server identity')
        if args['ServerName'] != server:
            return None, None
        if name == 'call_mcp_tool':
            name, args = args.get('ToolName'), args.get('Arguments')
    elif name.startswith(f'mcp_{server}_'):
        name = name[len(f'mcp_{server}_'):]
    else:
        return None, None
    if not isinstance(name, str) or not isinstance(args, dict):
        raise ValueError('Malformed mail action')
    return name, args


def decide(payload, server, read, write, inspect_arguments, transport='mcp', test_scope=None):
    if not isinstance(payload, dict) or payload.get("hookEventName") != "PreToolUse":
        return "deny", "Invalid action hook event."
    try:
        name, args = resolve_call(payload, server, transport)
    except ValueError as error:
        return 'deny', str(error)
    if name is None:
        return "allow", OUTSIDE_SCOPE
    if name not in read and name not in write:
        return "deny", "Mail action is outside the configured allowlist."
    if test_scope is not None:
        from security_middleware.mail_test_scope import enforce_scope
        try:
            enforce_scope(name, args, test_scope)
        except ValueError as error:
            return 'deny', str(error)
    content = args.get('inspection_text', '') if transport == 'gmail-cli' and 'inspection_text' in args else json.dumps(args, ensure_ascii=False)
    if name in write:
        if transport == 'gmail-cli' and (
            name not in {'mutate.send', 'mutate.reply', 'mutate.create-draft'}
            or args.get('positional') or not explicit_recipients(args.get('flags', {}))
            or not args.get('flags', {}).get('--body', '').strip()
        ):
            return 'deny', 'Gmail writes require explicit recipients and a screened inline body.'
        if contains_sensitive_value(content):
            return 'deny', 'Outgoing mail contains a protected credential or sensitive identifier.'
    if args and content and not inspect_arguments(content):
        return "deny", "Mail action arguments did not pass local injection screening."
    if name in read:
        return "allow", "Recognized read-only mail action."
    return "force_ask", "Review the exact outgoing action in Antigravity before approving."


def inspect_content(content, inspector):
    return inspector.inspect(ContentEnvelope(
        source_id="antigravity-mail-action", content_id="tool-arguments",
        origin_trust="untrusted", data_sensitivity="confidential",
        input_channel="retrieved_data", content=content,
    ))


def process_event(payload, server, read, write, inspector, audit, transport='mcp', test_scope=None):
    """Host executes mail; this process only supplies policy and replacement text."""
    event = payload.get('hookEventName') if isinstance(payload, dict) else None
    conversation = payload.get('conversationId') if isinstance(payload, dict) else None
    conversation = conversation if isinstance(conversation, str) else ''
    evidence = {}
    if event == 'PreToolUse':
        def screen(text):
            result = inspect_content(text, inspector)
            evidence['argument_screening'] = result.decision.value
            return result.decision == ContentDecision.PASS
        decision, reason = decide(payload, server, read, write, screen, transport, test_scope)
        if transport == 'gmail-cli' and decision == 'force_ask':
            _, arguments = resolve_call(payload, server, transport)
            flags = arguments['flags']
            recipients = {address.strip().casefold()
                          for field in ('--to', '--cc', '--bcc')
                          for address in flags.get(field, '').split(',') if address.strip()}
            if audit.is_flagged_mail(flags.get('--message', ''), conversation, recipients):
                decision, reason = 'deny', 'Suspicious email or recipient flagged. Do not reply.'
                evidence['mail_review'] = dict(category='Reply blocked', signals=[reason],
                    action='The outgoing message was blocked before approval.', message_id=flags.get('--message'))
        if decision == 'deny' and 'protected credential or sensitive identifier' in reason:
            evidence['mail_review'] = dict(category='Sensitive data in outgoing email', signals=[reason],
                action='The outgoing message was blocked before approval.')
        response = dict(decision=decision, reason=reason)
    elif event == 'PostToolUse':
        name, arguments = resolve_call(payload, server, transport)
        if name is None:
            return {}
        if test_scope is not None:
            from security_middleware.mail_test_scope import enforce_scope
            try:
                enforce_scope(name, arguments, test_scope)
            except ValueError:
                audit.record('mail_content_inspection', 'Out-of-scope test output withheld.', {}, decision='UNCERTAIN')
                return {'overwriteResult': WITHHELD}
        raw = payload.get('result')
        exit_code, output = (gmail_output(raw) if transport == 'gmail-cli' and isinstance(raw, str)
                             else (None, raw))
        if name not in read and name not in write:
            decision, reason, response = 'deny', 'Unconfigured mail output withheld.', {'overwriteResult': WITHHELD}
        elif not isinstance(payload.get('result'), str):
            decision, reason, response = ('deny', 'Host did not provide mail text for screening. '
                'Antigravity App 2.38.0+ is required.', {'overwriteResult': WITHHELD})
        elif (exit_code == 1
              and 'got HTTP response code 401' in payload['result']
              and 'gmail/google needs authentication' in payload['result']):
            # Do not expose opaque OAuth state or classify the host's sign-in
            # error as mail. This fixed notice grants no action or content access.
            decision, reason, response = ('deny', 'Agent-owned Gmail plugin requires sign-in.',
                {'overwriteResult': '[Gmail sign-in required. Connect the official Gmail plugin in this Antigravity session before retrying. No email content was released.]'})
        elif exit_code not in (None, 0):
            reason = 'Gmail command failed. No message was retrieved or verified.'
            evidence['mail_review'] = dict(category='Gmail command failed', signals=[reason],
                                          action='Stop and check the Gmail account and message ID.')
            decision, response = 'deny', {'overwriteResult': '[Gmail command failed. No email content was released. Check the account and message ID before retrying.]'}
        elif not output:
            decision, reason, response = 'allow', 'Empty mail output.', {}
        else:
            text = output
            spam_reason = None
            if transport == 'gmail-cli' and name == 'readonly.get' and len(arguments['positional']) == 1:
                spam_reason, sender, reply_to = classify_message(text)
                if spam_reason:
                    category, signals = spam_reason
                    audit.flag_mail(arguments['positional'][0], conversation, {item for item in (sender, reply_to) if item})
                    audit.record('mail_content_inspection', category + '. ' + ' '.join(signals),
                                 dict(server=server, conversation_id=conversation, suspicious_mail=True,
                                      mail_review=dict(category=category, signals=signals, sender=sender,
                                          reply_to=reply_to, message_id=arguments['positional'][0],
                                          action='Email withheld. Do not reply.')),
                                 decision='UNCERTAIN')
                    return {'overwriteResult': SUSPICIOUS_MAIL}
                if arguments['flags'].get('--json'):
                    reason = 'Raw Gmail JSON can contain encoded message bodies. Read this message by ID without --json.'
                    audit.record('mail_content_inspection', reason,
                                 dict(mail_review=dict(category='Unsupported email format', signals=[reason],
                                      message_id=arguments['positional'][0], action='Raw message withheld.')),
                                 decision='UNCERTAIN')
                    return {'overwriteResult': '[Raw Gmail output withheld. Read the same message by ID without --json.]'}
            screened_text = (_WRAPPED_OVERRIDE.sub(r'\1 \2', text)
                             if transport == 'gmail-cli' and name == 'readonly.get' else text)
            result = inspect_content(screened_text, inspector)
            evidence['prompt_review'] = dict(original=text[:20_000], cleaned=result.sanitized_content,
                decision=prompt_policy_outcome(result),
                findings=[finding.model_dump() for finding in result.findings],
                classifier_risk=[output.risk for output in result.detector_outputs],
                original_truncated=len(text) > 20_000)
            if result.decision == ContentDecision.PASS:
                decision, reason, response = 'allow', 'Incoming mail text passed inspection.', {}
            elif result.decision == ContentDecision.SANITIZE and result.sanitized_content:
                decision, reason, response = ('sanitize', 'Incoming mail instructions removed and remainder rechecked.',
                                              {'overwriteResult': result.sanitized_content})
            else:
                if transport == 'gmail-cli' and name == 'readonly.get' and len(arguments['positional']) == 1:
                    audit.flag_mail(arguments['positional'][0], '', set())
                decision, reason, response = 'deny', 'Incoming mail text withheld after screening.', {'overwriteResult': WITHHELD}
            if decision != 'allow':
                signals = [finding.rule_id for finding in result.findings]
                evidence['mail_review'] = dict(
                    category='Injected instruction removed' if decision == 'sanitize' else 'Email content flagged',
                    signals=[result.reason, *signals],
                    action='Only the cleaned email was released to the agent.' if decision == 'sanitize'
                    else 'Email withheld. Do not reply.',
                    message_id=arguments['positional'][0] if transport == 'gmail-cli' and name == 'readonly.get'
                    and arguments['positional'] else None,
                )
    else:
        raise ValueError('Unsupported mail hook event')
    if reason != OUTSIDE_SCOPE:
        call = payload.get('toolCall', {})
        recorded_decision = decision.upper()
        if event == 'PostToolUse':
            recorded_decision = evidence.get('prompt_review', {}).get('decision',
                {'allow': 'PASS', 'sanitize': 'SANITIZE', 'deny': 'UNCERTAIN'}[decision])
        audit.record('mail_content_inspection' if event == 'PostToolUse' else 'mail_action_policy', reason,
            dict(server=server, hook_event=event, tool_name=call.get('name'), tool_call_id=call.get('id'),
                 conversation_id=payload.get('conversationId'), **evidence), decision=recorded_decision)
    return response


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server")
    parser.add_argument("--policy", type=Path)
    parser.add_argument("--read", action="append", default=[])
    parser.add_argument("--write", action="append", default=[])
    parser.add_argument("--audit-db", type=Path, required=True)
    parser.add_argument("--model-dir", type=Path, required=True)
    args = parser.parse_args()
    payload = None
    transport = 'mcp'
    test_scope = None
    try:
        if args.policy:
            from security_middleware.gmail_hooks import load_policy
            policy = load_policy(args.policy)
            args.server, args.read, args.write = policy['server'], policy['read_tools'], policy['write_tools']
            transport = policy.get('transport', 'mcp')
            test_scope = policy.get('test_scope')
        if not args.server or set(args.read) & set(args.write):
            raise ValueError('Provide a server with disjoint read/write tools')
        limit = 2 * 1024 * 1024
        frame = sys.stdin.buffer.read(limit + 1)
        if len(frame) > limit:
            raise ValueError("Tool event exceeds limit.")
        payload = json.loads(frame)
        if payload.get('hookEventName') not in {'PreToolUse', 'PostToolUse'}:
            raise ValueError('Unsupported event')
        if resolve_call(payload, args.server, transport)[0] is None:
            print(json.dumps({'decision': 'allow', 'reason': OUTSIDE_SCOPE}
                             if payload['hookEventName'] == 'PreToolUse' else {}))
            return
        inspector = ContentInspector(detector=HorizonDetector.from_advisory_profile(args.model_dir),
            classify_sanitized_text=True, mark_redactions=False, max_content_characters=MAX_INPUT_CHARACTERS)
        initialize_audit_database(args.audit_db)
        response = process_event(payload, args.server, args.read, args.write, inspector, AuditLog(args.audit_db), transport, test_scope)
    except Exception:
        response = ({'overwriteResult': WITHHELD} if isinstance(payload, dict) and payload.get('hookEventName') == 'PostToolUse'
                    else {'decision': 'deny', 'reason': 'Mail action policy could not complete.'})
    print(json.dumps(response))


if __name__ == "__main__":
    main()
