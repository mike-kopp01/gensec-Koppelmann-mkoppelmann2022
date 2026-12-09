# Author: Michael Koppelmann
# Z-number: Z23649817
# Course: GenSec — Final Project (Siftfolio)

"""Extract and normalize indicators from text without contacting their hosts."""

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit


_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_DOMAIN = rf"(?:{_LABEL}\.)+[a-z](?:[a-z0-9-]{{0,61}}[a-z0-9])?"
_EMAIL = rf"[a-z0-9_+%~-]+(?:\.[a-z0-9_+%~-]+)*@{_DOMAIN}"
_IPV4 = r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}"
_IPV6 = r"(?:[0-9a-f]{0,4}:){2,}(?:[0-9a-f]{1,4}|(?:[0-9]{1,3}\.){3}[0-9]{1,3})?"
_IOCS = re.compile(
    rf"(?P<url>\bhttps?://[^\s<>\"'\\|]+)"
    rf"|(?P<email>(?<![\w.+%@~-]){_EMAIL}(?![\w-]|\.[\w-]))"
    rf"|(?P<ipv6>(?<![\w.:-])(?:\[{_IPV6}\](?::\d{{1,5}})?|{_IPV6})(?![\w:-]|\.\w))"
    rf"|(?P<ipv4>(?<![\w.-]){_IPV4}(?![\w-]|\.\w))"
    r"|(?P<hash>(?<![\w-])(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})(?![\w-]))"
    rf"|(?P<domain>(?<![\w.@-]){_DOMAIN}(?![\w-]|\.[\w-]))",
    re.IGNORECASE | re.ASCII,
)
_DEFANGED_SCHEMES = re.compile(r"\bhxxp(s?)(?=://)", re.IGNORECASE)
_DEFANGED_PUNCTUATION = re.compile(r"\[([.:@])\]|\(([.:@])\)|\{([.:@])\}")
_HTTP_SCHEMES = re.compile(r"\bhttp(s?)(?=://)", re.IGNORECASE)


@dataclass(frozen=True)
class IOC:
    kind: str
    value: str


def refang(value: str) -> str:
    """Restore hxxp(s) schemes and bracketed, parenthesized, or braced punctuation."""
    value = _DEFANGED_PUNCTUATION.sub(lambda match: match[1] or match[2] or match[3], value)
    return _DEFANGED_SCHEMES.sub(lambda match: "http" + match[1].lower(), value)


def defang(value: str) -> str:
    """Render an indicator in a form suitable for plain-text or Markdown reports."""
    value = refang(value)
    value = _HTTP_SCHEMES.sub(lambda match: "hxxp" + match[1].lower(), value)
    if "://" not in value and _parse_ip(value) and ":" in value:
        return value.replace(":", "[:]")
    return value.replace(".", "[.]").replace("@", "[@]")


def extract_iocs(text: str) -> list[IOC]:
    """Return unique IOCs in first-seen order, excluding non-public IP addresses."""
    indicators: dict[IOC, None] = {}
    for match in _IOCS.finditer(refang(text)):
        kind = match.lastgroup
        value = match.group()
        if kind in {"ipv4", "ipv6"}:
            kind = "ip"
            if value.startswith("["):
                value = value[1:value.index("]")]
            address = _parse_ip(value)
            if address is None or not _is_public(address):
                continue
            value = str(address)
        elif kind == "url":
            normalized = _normalize_url(value)
            if normalized is None:
                continue
            value = normalized
        elif kind == "email":
            mailbox, domain = value.rsplit("@", 1)
            value = f"{mailbox}@{domain.lower()}"
        else:
            value = value.lower()
        indicators[IOC(kind, value)] = None
    return list(indicators)


def parse_indicator(value: str) -> IOC | None:
    """Normalize one complete indicator and reject partial matches."""
    text = refang(value.strip())
    if not _IOCS.fullmatch(text):
        return None
    return next(iter(extract_iocs(text)), None)


def _parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(value.removeprefix("[").removesuffix("]"))
    except ValueError:
        return None


def _is_public(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address.is_global and not address.is_multicast and not address.is_reserved


def _normalize_url(value: str) -> str | None:
    value = value.rstrip(".,;!?")
    while value.endswith((")", "]", "}")):
        closer = value[-1]
        opener = {")": "(", "]": "[", "}": "{"}[closer]
        if value.count(closer) <= value.count(opener):
            break
        value = value[:-1]
    try:
        parts = urlsplit(value)
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None
    if host is None or parts.username is not None:
        return None
    address = _parse_ip(host)
    if address is not None:
        if not _is_public(address):
            return None
        host = f"[{address}]" if address.version == 6 else str(address)
    else:
        host = host.rstrip(".").lower()
        if not re.fullmatch(_DOMAIN, host, re.ASCII):
            return None
    if port is not None and (parts.scheme, port) not in {("http", 80), ("https", 443)}:
        host = f"{host}:{port}"
    return urlunsplit((parts.scheme, host, parts.path, parts.query, parts.fragment))
