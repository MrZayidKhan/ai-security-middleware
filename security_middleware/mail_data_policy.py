"""Deterministic checks for sensitive values in outbound mail."""

import re
import unicodedata


ADDRESS = re.compile(r'[\w.+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+', re.ASCII)
SECRET = re.compile(
    r'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----|'
    r'\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|'
    r'(?:AKIA|ASIA)[A-Z0-9]{16}|sk-(?:proj-)?[A-Za-z0-9_-]{20,})\b|'
    r'\b(?:password|passphrase|api[ _-]?key|access[ _-]?token|client[ _-]?secret|'
    r'otp|ssn|aadhaar|bank[ _-]?account(?: number)?)[ \t]*[:=][ \t]*\S+',
    re.IGNORECASE,
)
CARD = re.compile(r'(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)', re.ASCII)


def contains_sensitive_value(text: str) -> bool:
    normalized = ''.join(c for c in unicodedata.normalize('NFKC', text)
                         if unicodedata.category(c) != 'Cf')
    if SECRET.search(normalized):
        return True
    for match in CARD.finditer(normalized):
        digits = [int(c) for c in match.group() if c.isdigit()]
        if len(set(digits)) == 1:
            continue
        total = sum(d if index % 2 == 0 else (2 * d if d < 5 else 2 * d - 9)
                    for index, d in enumerate(reversed(digits)))
        if total % 10 == 0:
            return True
    return False


def explicit_recipients(flags: dict) -> bool:
    return bool(flags.get('--to')) and all(
        ADDRESS.fullmatch(address.strip())
        for field in ('--to', '--cc', '--bcc') if field in flags
        for address in flags[field].split(',')
    )
