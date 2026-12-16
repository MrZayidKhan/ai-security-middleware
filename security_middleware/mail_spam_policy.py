"""Conservative phishing indicators for the official Gmail message-read output."""

import json
import re
from email.utils import getaddresses

SUSPICIOUS_MAIL = '[Suspicious email withheld by Prompt Security Middleware. Do not reply to this message.]'
_LOGIN_REQUEST = re.compile(
    r'\b(?:verify|confirm|re-enter|enter|provide|submit)\b[^.\n]{0,80}'
    r'\b(?:your password|login credentials|sign-in details|one-time code|account credentials)\b',
    re.IGNORECASE,
)
_PRESSURE = re.compile(r'\b(?:within \d+ (?:hours?|minutes?)|suspend(?:ed)?|locked|immediately|final notice)\b', re.I)
_LINK = re.compile(r'https?://', re.I)
_HEADER = re.compile(r'^([A-Za-z][A-Za-z-]*):[ \t]*(.*)$')


def _address(value):
    addresses = getaddresses([value])
    if len(addresses) == 1 and re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', addresses[0][1]):
        return addresses[0][1].casefold()
    return None


def classify_message(text):
    """Return a reason and source identities when there is actionable evidence."""
    text = text.replace('\r\n', '\n')
    output = text.partition('Command output:\n')[2] if text.startswith('Command exited with code 0.') else text
    header_text, _, body = output.lstrip('\n').partition('\n\n')
    if '\n---\n' in header_text:
        header_text, _, body = output.lstrip('\n').partition('\n---\n')
    headers = {}
    labels = []
    if output.lstrip().startswith('{'):
        try:
            message = json.loads(output)
        except ValueError:
            return None, None, None
        if not isinstance(message, dict):
            return None, None, None
        labels = message.get('labelIds', [])
        body = message.get('body', '')
        if not isinstance(body, str):
            body = ''
        items = message.get('payload', {})
        items = items.get('headers', []) if isinstance(items, dict) else []
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict) and isinstance(item.get('name'), str) and isinstance(item.get('value'), str):
                    headers[item['name'].casefold()] = item['value']
    else:
        for line in header_text.splitlines():
            match = _HEADER.fullmatch(line)
            if not match:
                break
            headers[match[1].casefold()] = match[2]
    sender = _address(headers.get('from', ''))
    reply_to = _address(headers.get('reply-to', ''))
    if isinstance(labels, list) and 'SPAM' in labels:
        return ('Gmail spam label', ['Gmail labeled this message SPAM.']), sender, reply_to
    different_domain = bool(sender and reply_to and sender.split('@')[1] != reply_to.split('@')[1])
    content = ' '.join((headers.get('subject', '') + ' ' + body).split())
    urgency, link = bool(_PRESSURE.search(content)), bool(_LINK.search(content))
    if _LOGIN_REQUEST.search(content) and ((urgency and link) or different_domain):
        signals = ['The message requests account credentials.']
        if urgency and link:
            signals.extend(['The message pressures the recipient to act quickly.', 'The message contains a web link.'])
        if different_domain:
            signals.append('The Reply-To domain differs from the From domain.')
        return ('Possible phishing', signals), sender, reply_to
    return None, sender, reply_to
