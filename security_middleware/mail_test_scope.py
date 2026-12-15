"""Narrow, optional self-mail scope for live acceptance tests."""
import re


def validate_scope(value):
    if (not isinstance(value, dict) or not {'self_address', 'subject_prefix'} <= set(value)
            or set(value) - {'self_address', 'subject_prefix', 'message_ids'}):
        raise ValueError('Invalid self-mail test scope')
    address, prefix = value['self_address'], value['subject_prefix']
    if (not isinstance(address, str) or
            not re.fullmatch(r'[A-Za-z0-9._+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}', address)):
        raise ValueError('Invalid self-mail address')
    if not isinstance(prefix, str) or not re.fullmatch(r'[A-Za-z0-9_-]{12,80}', prefix):
        raise ValueError('Use a unique, plain-text test subject prefix')
    ids = value.get('message_ids', [])
    if (not isinstance(ids, list) or len(ids) > 3
            or any(not isinstance(i, str) or not re.fullmatch(r'[a-f0-9]{12,40}', i) for i in ids)
            or len(set(ids)) != len(ids)):
        raise ValueError('Invalid self-test message ID allowlist')
    return value


def enforce_scope(name, arguments, scope):
    validate_scope(scope)
    if not isinstance(arguments.get('flags'), dict) or not isinstance(arguments.get('positional'), list):
        raise ValueError('Self-mail tests require the literal official Gmail CLI route')
    flags, positional = arguments['flags'], arguments['positional']
    address, prefix = scope['self_address'], scope['subject_prefix']
    if arguments.get('account') is not None and arguments['account'].casefold() != address.casefold():
        raise ValueError('Selected Gmail account must match the confirmed self address')
    if name in {'readonly.search', 'readonly.read'}:
        query = f'from:{address} to:{address} subject:{prefix}'
        if positional != [query] or set(flags) - {'--max', '--json'}:
            raise ValueError('Only the exact self-addressed test query is allowed')
        limit = flags.get('--max', '')
        if not isinstance(limit, str) or not limit.isdigit() or not 1 <= int(limit) <= 3:
            raise ValueError('Self-mail tests must explicitly limit results to 1–3')
    elif name == 'readonly.get':
        if flags or len(positional) != 1 or positional[0] not in scope.get('message_ids', []):
            raise ValueError('Only a previously identified self-test message can be read by ID')
    elif name == 'mutate.reply':
        if (positional or set(flags) != {'--to', '--message', '--body'}
                or flags['--to'].casefold() != address.casefold()
                or flags['--message'] not in scope.get('message_ids', []) or not flags['--body']):
            raise ValueError('Replies require the identified self-test message and explicit self recipient')
    elif name in {'mutate.send', 'mutate.create-draft'}:
        if positional or set(flags) - {'--to', '--subject', '--body'}:
            raise ValueError('Self-mail writes cannot use CC, BCC, files or additional flags')
        if flags.get('--to', '').casefold() != address.casefold():
            raise ValueError('Test recipient must be the confirmed self address')
        subject = flags.get('--subject', '')
        if not (subject == prefix or subject.startswith(prefix + ' ')) or not flags.get('--body'):
            raise ValueError('Test writes need the unique subject prefix and an inline body')
    else:
        raise ValueError('Action is outside self-mail test scope')
