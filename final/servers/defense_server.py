# Author: Michael Koppelmann
# Z-number: Z23649817
# Course: GenSec — Final Project (Siftfolio)

"""Analyze defensive log evidence and write dry-run rule previews over MCP stdio.

From the final directory:
    uv run --locked python -m servers.defense_server
"""

import ipaddress
import logging
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any, Literal
from uuid import uuid4

from fastmcp import FastMCP

from lib.iocs import defang, extract_iocs as find_iocs
from lib.redaction import redact_secrets


LogFormat = Literal["auto", "auth", "nginx", "apache"]
FirewallFormat = Literal["iptables", "nftables", "ufw", "windows", "nginx"]
_RESULT = dict[str, Any]
_REPORTS = Path(__file__).resolve().parents[1] / "reports"
_MAX_CHARS = 2_000_000
_MAX_LINES = 10_000
_MAX_LINE_LENGTH = 16_384
_MONTHS = dict(zip("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), range(1, 13)))

_SYSLOG_STAMP = r"[A-Za-z]{3}[ ]+\d{1,2}[ ]+\d{2}:\d{2}:\d{2}"
_AUTH = re.compile(
    rf"^(?P<stamp>{_SYSLOG_STAMP}|\d{{4}}-\d{{2}}-\d{{2}}T\S+)\s+\S+\s+"
    r"sshd(?:-session)?(?:\[\d+\])?:\s+"
    r"(?P<outcome>Failed|Accepted)\s+(?P<auth_method>password|publickey|keyboard-interactive(?:/pam)?)"
    r"\s+for\s+(?:invalid user\s+)?(?P<user>[A-Za-z0-9_.@$-]{1,64})\s+"
    r"from\s+(?P<ip>\S+)\s+port\s+\d{1,5}\b"
)
_QUOTED = r'(?:\\.|[^"\\])*'
_ACCESS = re.compile(
    rf'^\s*(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<stamp>[^]]+)\]\s+'
    rf'"(?P<request>{_QUOTED})"\s+(?P<status>[1-5]\d{{2}})\s+(?:\d+|-)'
    rf'(?:\s+"{_QUOTED}"\s+"(?P<agent>{_QUOTED})")?(?:[ \t]+.*)?$'
)
_ACCESS_STAMP = re.compile(r"(\d{1,2})/([A-Za-z]{3})/(\d{4}):(\d{2}:\d{2}:\d{2}) ([+-]\d{4})")
_SCANNERS = re.compile(
    r"(?<![\w-])(?:sqlmap|nikto|nmap|nuclei|masscan|wpscan|zgrab2?|acunetix|nessus|"
    r"gobuster|dirbuster|ffuf)(?![\w-])",
    re.IGNORECASE,
)
_FORMAT_NAMES = {"auto", "auth", "nginx", "apache"}
_FIREWALL_NOTES = {
    "iptables": "IPv4 rules use iptables. IPv6 rules use ip6tables.",
    "nftables": "The rules refer to the existing inet filter input chain.",
    "ufw": "IPv6 rules require IPv6 support in UFW.",
    "windows": "PowerShell syntax for Windows Defender Firewall.",
    "nginx": "Each deny directive belongs inside the intended nginx configuration context.",
}

mcp = FastMCP("Siftfolio Defense")


@dataclass(frozen=True)
class Event:
    line: int
    kind: str
    timestamp: datetime
    source_ip: str
    outcome: str | None = None
    auth_method: str | None = None
    username: str | None = None
    method: str | None = None
    path: str | None = None
    status: int | None = None
    scanner: str | None = None

    def public_fields(self) -> _RESULT:
        fields = vars(self) | {"timestamp": self.timestamp.isoformat()}
        return {name: value for name, value in fields.items() if value is not None}


def _lines(log_text: str) -> list[str]:
    if len(log_text) > _MAX_CHARS:
        raise ValueError(f"Log text is limited to {_MAX_CHARS:,} characters.")
    lines = log_text.splitlines()
    if len(lines) > _MAX_LINES or any(len(line) > _MAX_LINE_LENGTH for line in lines):
        raise ValueError(f"Provide up to {_MAX_LINES:,} lines of {_MAX_LINE_LENGTH:,} characters each.")
    return lines


def _timestamp(stamp: str, year: int, *, access: bool) -> datetime:
    if access:
        match = _ACCESS_STAMP.fullmatch(stamp)
        if match is None:
            raise ValueError("Unsupported access log timestamp")
        day, month, year_text, clock, offset = match.groups()
        stamp = f"{year_text}-{_MONTHS[month]:02d}-{int(day):02d}T{clock}{offset[:3]}:{offset[3:]}"
    elif stamp[0].isalpha():
        month, day, clock = stamp.split()
        stamp = f"{year:04d}-{_MONTHS[month]:02d}-{int(day):02d}T{clock}"

    if stamp.endswith("Z"):
        stamp = stamp[:-1] + "+00:00"
    value = datetime.fromisoformat(stamp)
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _event(line: str, number: int, log_format: LogFormat, year: int) -> Event | None:
    auth = _AUTH.match(line) if log_format in {"auto", "auth"} else None
    access = _ACCESS.match(line) if not auth and log_format in {"auto", "nginx", "apache"} else None
    match = auth or access
    if match is None or "%" in match["ip"]:
        return None
    try:
        timestamp = _timestamp(match["stamp"], year, access=bool(access))
        source_ip = str(ipaddress.ip_address(match["ip"]))
    except (ValueError, KeyError, OverflowError):
        return None

    if auth:
        return Event(
            number, "ssh_auth", timestamp, source_ip,
            outcome=auth["outcome"].lower(), auth_method=auth["auth_method"],
            username=auth["user"],
        )

    request = match["request"].split()
    method = request[0] if request and re.fullmatch(r"[A-Z]{1,16}", request[0]) else None
    path = None
    if method and len(request) >= 2 and request[1].startswith("/"):
        path = redact_secrets(re.split(r"[?#]", request[1], maxsplit=1)[0])[:500]
    scanner = _SCANNERS.search(match["agent"] or "")
    return Event(
        number, "http_access", timestamp, source_ip,
        method=method, path=path, status=int(match["status"]),
        scanner=scanner.group().lower() if scanner else None,
    )


def _parse(log_text: str, log_format: LogFormat, reference_year: int | None) -> tuple[list[Event], int]:
    if log_format not in _FORMAT_NAMES:
        raise ValueError("Use auto, auth, nginx, or apache.")
    year = datetime.now(timezone.utc).year if reference_year is None else reference_year
    if not 1 <= year <= 9999:
        raise ValueError("Reference year must be between 1 and 9999.")
    events = []
    skipped = 0
    for number, line in enumerate(_lines(log_text), start=1):
        if not line.strip():
            continue
        event = _event(line, number, log_format, year)
        if event is None:
            skipped += 1
        else:
            events.append(event)
    return events, skipped


@mcp.tool()
def parse_log(log_text: str, log_format: LogFormat = "auto", reference_year: int | None = None) -> _RESULT:
    """Parse text from SSH auth.log or nginx/Apache Common and Combined access logs.

    Set reference_year for classic syslog timestamps without a year. They are
    interpreted as UTC. Results include parsed fields and original line numbers.
    """
    events, skipped = _parse(log_text, log_format, reference_year)
    return {
        "parsed_lines": len(events),
        "skipped_lines": skipped,
        "events": [event.public_fields() for event in events],
    }


@mcp.tool()
def extract_iocs(log_text: str) -> _RESULT:
    """Extract distinct public IOCs with sighting counts and one-based line references."""
    indicators: dict[tuple[str, str], _RESULT] = {}
    for number, line in enumerate(_lines(log_text), start=1):
        for indicator in find_iocs(redact_secrets(line)):
            key = (indicator.kind, indicator.value)
            detail = indicators.setdefault(
                key,
                {"kind": indicator.kind, "value": indicator.value, "defanged": defang(indicator.value),
                 "lines_seen": 0, "line_numbers": []},
            )
            detail["lines_seen"] += 1
            if len(detail["line_numbers"]) < 20:
                detail["line_numbers"].append(number)
    return {"indicators": list(indicators.values())}


def _peak_window(
    events: list[Event], seconds: int, *, min_count: int, distinct_users: bool = False
) -> list[Event]:
    ordered = sorted(events, key=lambda event: (event.timestamp, event.line))
    users: Counter[str | None] = Counter()
    start = 0
    best_start, best_end = 0, 0
    best_rank = (0, 0)
    for end, event in enumerate(ordered, start=1):
        if distinct_users:
            users[event.username] += 1
        while (event.timestamp - ordered[start].timestamp).total_seconds() > seconds:
            if distinct_users:
                old_user = ordered[start].username
                users[old_user] -= 1
                if not users[old_user]:
                    del users[old_user]
            start += 1
        count = end - start
        rank = (len(users), count)
        if count >= min_count and rank > best_rank:
            best_start, best_end = start, end
            best_rank = rank
    return ordered[best_start:best_end]


def _finding(
    kind: str, attack_id: str, hits: list[Event], *, description: str, **details: Any
) -> _RESULT:
    return {
        "kind": kind,
        "mitre_attack_id": attack_id,
        "source_ip": hits[0].source_ip,
        "start": hits[0].timestamp.isoformat(),
        "end": hits[-1].timestamp.isoformat(),
        "event_count": len(hits),
        "line_numbers": [event.line for event in hits[:20]],
        "description": description,
        **details,
    }


@mcp.tool()
def detect_anomalies(
    log_text: str, log_format: LogFormat = "auto", reference_year: int | None = None
) -> _RESULT:
    """Detect SSH guessing and stuffing patterns, scanner agents, and per-source HTTP error bursts."""
    events, skipped = _parse(log_text, log_format, reference_year)
    by_account: dict[tuple[str, str | None], list[Event]] = defaultdict(list)
    by_source: dict[str, list[Event]] = defaultdict(list)
    scanner_hits: dict[tuple[str, str], list[Event]] = defaultdict(list)
    web_errors: dict[tuple[str, int], list[Event]] = defaultdict(list)
    password_methods = {"password", "keyboard-interactive", "keyboard-interactive/pam"}
    for event in events:
        if event.outcome == "failed" and event.auth_method in password_methods:
            by_account[event.source_ip, event.username].append(event)
            by_source[event.source_ip].append(event)
        if event.scanner:
            scanner_hits[event.source_ip, event.scanner].append(event)
        if event.status and event.status >= 400:
            web_errors[event.source_ip, event.status // 100].append(event)

    findings = []
    for (_, username), attempts in by_account.items():
        hits = _peak_window(attempts, 300, min_count=5)
        if hits:
            findings.append(_finding(
                "ssh_brute_force", "T1110.001", hits, username=username, window_seconds=300,
                description="Repeated SSH password failures against one account.",
            ))
    for attempts in by_source.values():
        hits = _peak_window(attempts, 300, min_count=6, distinct_users=True)
        users = {event.username for event in hits}
        if len(users) >= 5:
            findings.append(_finding(
                "possible_credential_stuffing", "T1110.004", hits,
                distinct_users=len(users), window_seconds=300,
                description="Failures across several accounts are consistent with stuffing or spraying. Credential reuse is unverified.",
            ))
    for (_, scanner), requests in scanner_hits.items():
        ordered = sorted(requests, key=lambda event: (event.timestamp, event.line))
        findings.append(_finding(
            "scanner_user_agent", "T1595.002", ordered, scanner=scanner,
            description="A request used a known scanner user-agent token. User agents can be spoofed.",
        ))
    for (_, family), requests in web_errors.items():
        hits = _peak_window(requests, 60, min_count=10)
        if hits:
            description = (
                "A burst of client errors may indicate probing. Check request and routing context."
                if family == 4 else
                "A burst of server errors warrants checking for application exhaustion and service faults."
            )
            findings.append(_finding(
                f"http_{family}xx_spike", "T1595.002" if family == 4 else "T1499.003",
                hits, window_seconds=60, description=description, mitre_mapping="contextual",
            ))
    findings.sort(key=lambda finding: (finding["start"], finding["source_ip"], finding["kind"]))
    return {"findings": findings, "parsed_lines": len(events), "skipped_lines": skipped}


def _rule(address: str, version: int, format: FirewallFormat) -> str:
    if format == "iptables":
        binary = "iptables" if version == 4 else "ip6tables"
        return f"{binary} -A INPUT -s {address} -j DROP"
    if format == "nftables":
        family = "ip" if version == 4 else "ip6"
        return f"nft add rule inet filter input {family} saddr {address} drop"
    if format == "ufw":
        return f"ufw deny from {address}"
    if format == "windows":
        return (
            f"New-NetFirewallRule -DisplayName 'Siftfolio preview {address}' "
            f"-Direction Inbound -Action Block -RemoteAddress '{address}'"
        )
    return f"deny {address};"


@mcp.tool()
def generate_blocklist(ips: list[str], format: FirewallFormat) -> _RESULT:
    """Write a dry-run text preview under final/reports using only literal IP addresses."""
    if format not in _FIREWALL_NOTES:
        raise ValueError("Choose iptables, nftables, ufw, windows, or nginx.")
    if not 1 <= len(ips) <= 1000:
        raise ValueError("Provide 1 to 1,000 literal IP addresses.")

    addresses = set()
    for index, value in enumerate(ips, start=1):
        try:
            address = ipaddress.ip_address(value.strip())
            if "%" in value:
                raise ValueError("Scoped address")
        except ValueError:
            raise ValueError(f"Entry {index} must be a literal IPv4 or IPv6 address.") from None
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        if address.is_loopback or address.is_unspecified or address.is_multicast:
            raise ValueError(f"Entry {index} is unsuitable for a source-address block.")
        addresses.add(address)

    rules = [
        _rule(str(address), address.version, format)
        for address in sorted(addresses, key=lambda address: (address.version, int(address)))
    ]
    if _REPORTS.resolve() != _REPORTS.parent.resolve() / _REPORTS.name:
        raise ValueError("The reports directory must resolve inside final/.")
    _REPORTS.mkdir(exist_ok=True)
    name = f"blocklist-{format}-{uuid4().hex}.txt"
    destination = _REPORTS / name
    preview = "# DRY RUN ONLY. These rules have not been applied.\n"
    preview += f"# {_FIREWALL_NOTES[format]}\n" + "\n".join(rules) + "\n"
    temporary = None
    try:
        with NamedTemporaryFile(mode="w", encoding="utf-8", dir=_REPORTS, delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(preview)
        temporary.replace(destination)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return {"dry_run": True, "format": format, "rule_count": len(rules), "report": f"final/reports/{name}"}


if __name__ == "__main__":
    logging.disable(logging.CRITICAL)
    mcp.run(transport="stdio", show_banner=False)
