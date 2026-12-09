# Author: Michael Koppelmann
# Z-number: Z23649817
# Course: GenSec — Final Project (Siftfolio)

"""Remove common credential forms and known secret values from text."""

import re
from collections.abc import Iterable


REDACTED = "[REDACTED]"
_PRIVATE_KEY = re.compile(
    r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----.*?"
    r"-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----",
    re.DOTALL,
)
_AUTH = re.compile(r"\b(bearer|basic)([ \t]+)[a-z0-9._~+/=-]+", re.IGNORECASE)
_URL_AUTH = re.compile(r"(\bhttps?://)[^\s/@]+:[^\s/@]+@", re.IGNORECASE)
_ASSIGNMENT = re.compile(
    r"(?P<label>\b(?:[a-z0-9]+[_-])*"
    r"(?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|"
    r"authorization|password|passwd|secret|token)[\"']?[ \t]*[:=][ \t]*)"
    r"""(?!\[REDACTED\])(?P<value>"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|"""
    r"""(?:bearer|basic)[ \t]+[a-z0-9._~+/=-]+|[^\s,;&<>"'}\]]+)""",
    re.IGNORECASE,
)
_TOKEN = re.compile(
    r"\b(?:AIza[a-zA-Z0-9_-]{35}|gh[pousr]_[a-zA-Z0-9]{20,}|"
    r"github_pat_[a-zA-Z0-9_]{20,}|sk-[a-zA-Z0-9_-]{20,}|"
    r"eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+)(?![\w-])"
)


def redact_secrets(text: str, secrets: Iterable[str] = ()) -> str:
    """Redact credential patterns and caller-supplied literal values."""
    literals = sorted({secret for secret in secrets if secret}, key=len, reverse=True)
    text = _PRIVATE_KEY.sub(REDACTED, text)
    text = _URL_AUTH.sub(lambda match: f"{match[1]}{REDACTED}@", text)
    text = _ASSIGNMENT.sub(_redact_assignment, text)
    text = _AUTH.sub(lambda match: f"{match[1]}{match[2]}{REDACTED}", text)
    text = _TOKEN.sub(REDACTED, text)
    if literals:
        pattern = re.compile("|".join(map(re.escape, [REDACTED, *literals])))
        text = pattern.sub(REDACTED, text)
    return text


def _redact_assignment(match: re.Match[str]) -> str:
    value = match["value"]
    if value.startswith(("'", '"')):
        return f'{match["label"]}{value[0]}{REDACTED}{value[-1]}'
    return match["label"] + REDACTED
