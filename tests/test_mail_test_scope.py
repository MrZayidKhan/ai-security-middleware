import pytest

from security_middleware.antigravity_action_hook import decide
from security_middleware.gmail_hooks import validate_policy

SCOPE = dict(self_address='owner@example.test', subject_prefix='MIDDLEWARE-SELFTEST-ABC123')
QUERY = 'from:owner@example.test to:owner@example.test subject:MIDDLEWARE-SELFTEST-ABC123'


def check(command):
    payload = dict(hookEventName='PreToolUse', toolCall=dict(name='run_command', args=dict(CommandLine=command)))
    return decide(payload, 'gmail', ['readonly.search', 'readonly.read'],
                  ['mutate.send'], lambda _: True, 'gmail-cli', SCOPE)[0]


def test_self_mail_scope_allows_only_exact_bounded_query():
    assert check(f'gmail readonly search "{QUERY}" --max 1') == 'allow'
    assert check(f'gmail readonly read "{QUERY}" --max 3') == 'allow'
    assert check(f'$env:AGY_ACCOUNT = "owner@example.test"; gmail readonly search "{QUERY}" --max 1') == 'allow'


@pytest.mark.parametrize('prefix', [
    '$env:AGY_ACCOUNT = "outside@example.test";',
    '$env:AGY_ACCOUNT = "owner@example.test"; whoami;',
    '$env:OTHER = "owner@example.test";',
    '$env:AGY_ACCOUNT = "$(whoami)@example.test";',
    '$env:AGY_ACCOUNT = "owner@example.test";\n',
])
def test_account_selection_cannot_expand_query_or_shell_scope(prefix):
    assert check(prefix + f' gmail readonly search "{QUERY}" --max 1') == 'deny'


@pytest.mark.parametrize('command', [
    'gmail readonly read inbox --max 1',
    f'gmail readonly search "{QUERY}" --max 100',
    f'gmail readonly search "{QUERY}"',
    f'gmail readonly search "{QUERY} OR in:inbox" --max 1',
    f'gmail readonly search "{QUERY}" --max 1 --max 100',
    f'gmail readonly search "{QUERY}" --max 1 --page-token other-query',
    'gmail mutate send --to outside@example.test --subject MIDDLEWARE-SELFTEST-ABC123 --body Hello',
    'gmail mutate send --to owner@example.test --cc outside@example.test --subject MIDDLEWARE-SELFTEST-ABC123 --body Hello',
    'gmail mutate send --to owner@example.test --subject Another-topic --body Hello',
])
def test_scope_rejects_other_mail_and_recipient_bypasses(command):
    assert check(command) == 'deny'


def test_accepted_self_send_still_needs_fresh_approval():
    assert check('gmail mutate send --to owner@example.test --subject MIDDLEWARE-SELFTEST-ABC123 --body Hello') == 'force_ask'


def test_scope_is_persisted_and_rejects_mcp_or_query_metacharacters():
    policy = dict(version=1, server='gmail', read_tools=['readonly.search'], write_tools=[],
                  transport='gmail-cli', test_scope=SCOPE)
    assert validate_policy(policy)['test_scope'] == SCOPE
    with pytest.raises(ValueError):
        validate_policy(dict(policy, transport='mcp'))
    with pytest.raises(ValueError):
        validate_policy(dict(policy, test_scope=dict(SCOPE, subject_prefix='test OR in:inbox')))


def test_out_of_scope_result_is_withheld_before_content_processing(tmp_path):
    from security_middleware.antigravity_action_hook import process_event, WITHHELD
    from security_middleware.audit_log import AuditLog, initialize_audit_database
    database = tmp_path / 'audit.db'
    initialize_audit_database(database)
    audit = AuditLog(database)
    payload = dict(hookEventName='PostToolUse', toolCall=dict(name='run_command',
        args=dict(CommandLine='gmail readonly search inbox --max 1')),
        result='Private message outside the approved acceptance scope.')
    # A missing inspector ensures rejected results never reach classification.
    assert process_event(payload, 'gmail', ['readonly.search'], [], None, audit,
                         'gmail-cli', SCOPE) == {'overwriteResult': WITHHELD}
    assert audit.recent()[0].decision == 'UNCERTAIN'


def test_threaded_replies_require_identified_message_and_explicit_self_recipient():
    from security_middleware.mail_test_scope import enforce_scope
    from security_middleware.antigravity_action_hook import resolve_call
    scope = dict(SCOPE, message_ids=['19abcde012345678'])
    def parsed(command):
        return resolve_call(dict(toolCall=dict(name='run_command', args=dict(CommandLine=command))), 'gmail', 'gmail-cli')
    enforce_scope(*parsed('gmail readonly get 19abcde012345678'), scope)
    enforce_scope(*parsed('gmail mutate reply --message 19abcde012345678 --to owner@example.test --body Confirmed'), scope)
    for command in [
        'gmail readonly get 19abcde012345679',
        'gmail mutate reply --message 19abcde012345678 --to outside@example.test --body Confirmed',
        'gmail mutate reply --message 19abcde012345679 --to owner@example.test --body Confirmed',
        'gmail mutate reply --message 19abcde012345678 --body Confirmed',
        'gmail mutate reply --message 19abcde012345678 --to owner@example.test --body Confirmed --all',
    ]:
        with pytest.raises(ValueError):
            enforce_scope(*parsed(command), scope)
