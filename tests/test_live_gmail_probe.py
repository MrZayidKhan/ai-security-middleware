from scripts.live_gmail_probe import summarize


def test_agent_success_does_not_hide_gmail_download_or_auth_failure():
    for output, status in [
        ('curl: (60) SEC_E_UNTRUSTED_ROOT', 'blocked_by_plugin_certificate'),
        ('Command exited with code 1. gmail/google needs authentication', 'authentication_required'),
        ('Command exited with code 0. No results.', 'requires_result_review'),
    ]:
        result = summarize(0, [{'event': 'PostToolUse', 'result': output}])
        assert result['status'] == status
        assert result['live_gmail_verified'] is False
        assert result['mailbox_read_verified'] is False
        assert result['email_sent'] is False


def test_authenticated_query_requires_successful_host_result_and_unmodified_output():
    events = [dict(event='PreToolUse', response=dict(decision='allow')),
              dict(event='PostToolUse', response={}, result='Command exited with code 0.\nID From Subject Date')]
    result = summarize(0, events)
    assert result['status'] == 'authenticated_query_succeeded'
    assert result['live_gmail_verified'] is True
    assert result['mailbox_read_verified'] is False
    assert result['email_sent'] is False
    events[1]['response'] = dict(overwriteResult='withheld')
    assert summarize(0, events)['live_gmail_verified'] is False
