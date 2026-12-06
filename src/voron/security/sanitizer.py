"""PII and secret sanitizer.

Aggressive, deterministic masking for evidence lines. The goal is that a
report never contains raw credentials, hashes, emails, phones, IPs or private
keys. Masking is not a guarantee and does not replace legal review.
"""
from __future__ import annotations

import ipaddress
import re

REDACTED_HASH = "[REDACTED_HASH]"
REDACTED_IP = "[REDACTED_IP]"
REDACTED_KEY = "[REDACTED_PRIVATE_KEY]"
REDACTED = "[REDACTED]"

_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)
_BEARER_RE = re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._\-]{8,}")
_BCRYPT_RE = re.compile(r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}")
_ARGON2_RE = re.compile(r"\$argon2(?:id|i|d)\$[^\s]+")
_HASH_RE = re.compile(r"\b[A-Fa-f0-9]{32,}\b")
_KV_SECRET_RE = re.compile(
    r"(?i)(?P<key>(?:[A-Za-z0-9]+[_-])*(?:password|passwd|pwd|pass|secret|token|"
    r"api[_-]?key|apikey|access[_-]?key|private[_-]?key|"
    r"client[_-]?secret|auth))"
    r"(?P<sep>\s*[:=]\s*)"
    r"(?P<value>\"[^\"]*\"|'[^']*'|[^\s,;]+)"
)
_CRED_PAIR_RE = re.compile(
    r"(?P<email>[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24})"
    r"(?P<sep>[:;|,])"
    r"(?P<secret>[^\s:;|,]{6,})"
)
_EMAIL_RE = re.compile(
    r"(?P<local>[A-Za-z0-9._%+\-]+)@(?P<domain>[A-Za-z0-9.\-]+\.[A-Za-z]{2,24})"
)
_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_IPV4_CANDIDATE_RE = re.compile(
    r"(?<![\w.])(?P<ip>\d{1,3}(?:\.\d{1,3}){3})(?![\w.])"
)
_IPV6_CANDIDATE_RE = re.compile(r"(?<![\w:])(?P<ip>[0-9A-Fa-f:]{2,39})(?![\w:])")
_PHONE_CANDIDATE_RE = re.compile(r"(?<![\w.])(?P<phone>\+?\d[\d\s().\-]{5,}\d)(?![\w.])")
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_SQL_LITERAL_RE = re.compile(r"'(?:''|[^'])*'")
_MASKED_EMAIL_LITERAL_RE = re.compile(
    r"^'[A-Za-z0-9]\*\*\*@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}'$"
)


def _mask_email(match: re.Match[str]) -> str:
    local = match.group("local")
    first = local[0] if local else ""
    return f"{first}***@{match.group('domain')}"


def _mask_ipv4(match: re.Match[str]) -> str:
    value = match.group("ip")
    parts = value.split(".")
    try:
        if len(parts) != 4 or any(int(part) > 255 for part in parts):
            return value
    except ValueError:
        return value
    return f"{parts[0]}.{parts[1]}.*.*"


def _mask_ipv6(match: re.Match[str]) -> str:
    value = match.group("ip")
    if value.count(":") < 2:
        return value
    if value.count(":") == 2 and "::" not in value:
        return value
    try:
        ipaddress.IPv6Address(value)
    except ValueError:
        return value
    return REDACTED_IP


def _mask_card(match: re.Match[str]) -> str:
    digits = re.sub(r"\D", "", match.group(0))
    if not 13 <= len(digits) <= 19:
        return match.group(0)
    return f"{digits[:4]}****{digits[-4:]}"


def _mask_sql_literal(match: re.Match[str]) -> str:
    value = match.group(0)
    inner = value[1:-1]
    if REDACTED_HASH in inner or _MASKED_EMAIL_LITERAL_RE.match(value):
        return value
    return "'***'"


def _mask_phone(match: re.Match[str]) -> str:
    raw = match.group("phone")
    if _ISO_DATE_RE.match(raw.strip()):
        return raw
    digits = re.sub(r"\D", "", raw)
    if not 7 <= len(digits) <= 15:
        return raw
    prefix = "+" if raw.lstrip().startswith("+") else ""
    return f"{prefix}{digits[0]}***{digits[-2:]}"


def sanitize_sample(text: str) -> str:
    """Mask PII and secrets in one line of evidence."""
    if not text:
        return ""

    text = _PRIVATE_KEY_RE.sub(REDACTED_KEY, text)
    text = _BEARER_RE.sub(lambda m: f"{m.group(1)}{REDACTED_HASH}", text)
    text = _BCRYPT_RE.sub(REDACTED_HASH, text)
    text = _ARGON2_RE.sub(REDACTED_HASH, text)
    text = _KV_SECRET_RE.sub(
        lambda m: f"{m.group('key')}{m.group('sep')}{REDACTED_HASH}", text
    )
    text = _CRED_PAIR_RE.sub(
        lambda m: f"{m.group('email')}{m.group('sep')}{REDACTED_HASH}", text
    )
    text = _EMAIL_RE.sub(_mask_email, text)
    text = _HASH_RE.sub(REDACTED_HASH, text)
    text = _SQL_LITERAL_RE.sub(_mask_sql_literal, text)
    text = _CARD_CANDIDATE_RE.sub(_mask_card, text)
    text = _IPV4_CANDIDATE_RE.sub(_mask_ipv4, text)
    text = _IPV6_CANDIDATE_RE.sub(_mask_ipv6, text)
    text = _PHONE_CANDIDATE_RE.sub(_mask_phone, text)
    return text


def sanitize_lines(
    text: str,
    max_lines: int = 5,
    max_line_chars: int = 500,
) -> list[str]:
    """Return at most ``max_lines`` non-empty, masked evidence lines."""
    if max_lines <= 0:
        return []
    lines: list[str] = []
    for raw in text.splitlines():
        if not raw.strip():
            continue
        masked = sanitize_sample(raw).strip()
        if not masked:
            continue
        lines.append(masked[:max_line_chars])
        if len(lines) >= max_lines:
            break
    return lines
