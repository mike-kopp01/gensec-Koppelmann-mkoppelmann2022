# Author: Michael Koppelmann
# Z-number: Z23649817
# Course: GenSec — Final Project (Siftfolio)

"""Project untrusted tool data into structured evidence and render a triage report."""

from dataclasses import dataclass
from html import escape
from pathlib import Path
from uuid import uuid4

from lib.scoring import RiskScore, score_risk


@dataclass(frozen=True)
class Evidence:
    subject: str
    source: str
    status: str
    detail: str = ""
    signal: int | None = None


@dataclass(frozen=True)
class Finding:
    kind: str
    attack_id: str
    source_ip: str
    count: int
    lines: tuple[int, ...]


_FINDING_RULES = {
    "ssh_brute_force": (
        "T1110.001", 75, "Review adjacent SSH successes and confirm the affected account and source."
    ),
    "possible_credential_stuffing": (
        "T1110.004", 65, "Correlate multi-account failures with identity logs and verify MFA coverage."
    ),
    "scanner_user_agent": (
        "T1595.002", 45, "Correlate scanner user agents with requested paths and proxy or WAF telemetry."
    ),
    "http_4xx_spike": (
        "T1595.002", 35, "Review 4xx bursts for probing, routing errors, or legitimate client retries."
    ),
    "http_5xx_spike": (
        "T1499.003", 45, "Review application errors and resource metrics around the 5xx burst."
    ),
}
_STATUSES = {
    "ok", "invalid_input", "missing_key", "not_found", "unauthorized", "forbidden",
    "provider_error", "rate_limited", "timeout", "tool_error",
}


def count(value: object) -> int | None:
    """Accept only bounded JSON integer counts."""
    return value if type(value) is int and 0 <= value <= 1_000_000_000 else None


def provider_evidence(subject: str, source: str, payload: dict) -> Evidence:
    """Keep fixed labels and numeric evidence. Drop provider prose and raw URLs."""
    status = payload.get("status")
    if not isinstance(status, str) or status not in _STATUSES:
        return Evidence(subject, source, "tool_error", "Unexpected MCP response.")
    if status != "ok":
        return Evidence(subject, source, status)

    data = payload.get("data")
    if not isinstance(data, dict):
        return Evidence(subject, source, "tool_error", "Missing structured provider data.")
    signal = None
    detail = "Context only."
    if source == "virustotal":
        stats = data.get("last_analysis_stats")
        stats = stats if isinstance(stats, dict) else {}
        malicious = count(stats.get("malicious"))
        suspicious = count(stats.get("suspicious"))
        if malicious is not None or suspicious is not None:
            signal = min(100, 15 * (malicious or 0) + 5 * (suspicious or 0))
            detail = f"Malicious detections {malicious}, suspicious detections {suspicious}."
        else:
            detail = "Detection counts unavailable."
    elif source == "abuseipdb":
        confidence = count(data.get("abuseConfidenceScore"))
        if confidence is not None and confidence <= 100:
            signal = confidence
            detail = f"Abuse confidence {confidence}%. Reports {count(data.get('totalReports'))}."
    elif source == "greynoise":
        classification = data.get("classification")
        if classification == "malicious":
            signal, detail = 70, "Classified as malicious."
        elif classification == "benign":
            signal, detail = 0, "Classified as benign."
        elif classification == "unknown":
            detail = "Classification unknown."
    elif source == "otx":
        pulses = count(data.get("pulse_count"))
        if pulses is not None:
            signal = min(55, 15 + pulses * 5) if pulses else 0
            detail = f"Associated pulses {pulses}."
    elif source == "urlscan" and isinstance(data.get("matches"), list):
        detail = f"Existing archived results returned {len(data['matches'])}."
    elif source == "crtsh" and (certificates := count(data.get("certificate_count"))) is not None:
        detail = f"Certificate records {certificates}. Certificate issuance is context only."
    return Evidence(subject, source, status, detail, signal)


def local_finding(kind: str, source_ip: str, total: int, lines: tuple[int, ...]) -> Finding | None:
    rule = _FINDING_RULES.get(kind)
    return Finding(kind, rule[0], source_ip, total, lines) if rule else None


def log_signal(findings: list[Finding], parsed_lines: int) -> int | None:
    if not parsed_lines:
        return None
    return max((_FINDING_RULES[item.kind][1] for item in findings), default=0)


def _cell(value: object) -> str:
    return escape(str(value), quote=False).replace("|", r"\|").replace("\r", " ").replace("\n", " ")


def _assessment(
    subjects: dict[str, str], evidence: list[Evidence], sightings: dict[str, int]
) -> tuple[str, RiskScore]:
    signals: dict[str, dict[str, int | None]] = {subject: {} for subject in subjects}
    for item in evidence:
        signals.setdefault(item.subject, {})[item.source] = item.signal
    assessments = [
        (subject, score_risk(source_scores, sightings=sightings.get(subject, 0)))
        for subject, source_scores in signals.items()
    ]
    return max(assessments, key=lambda pair: (pair[1]["rated"], pair[1]["score"]), default=("", score_risk({})))


def _recommended_actions(result: RiskScore, findings: list[Finding]) -> list[str]:
    actions = list(dict.fromkeys(_FINDING_RULES[item.kind][2] for item in findings))
    if result["score"] > 0:
        actions.append("Verify the strongest evidence in local telemetry and review proposed containment with an analyst.")
    elif result["rated"]:
        actions.append("Review coverage gaps and continue monitoring the related telemetry.")
    else:
        actions.append("Collect additional telemetry or restore available sources before making a disposition.")
    return actions


def write_report(
    directory: Path,
    *,
    mock: bool,
    subjects: dict[str, str],
    evidence: list[Evidence],
    findings: list[Finding],
    sightings: dict[str, int],
    notes: list[str],
) -> Path:
    """Write a Markdown report using projected evidence and deterministic scoring."""
    subject, result = _assessment(subjects, evidence, sightings)
    score = result["score"]
    if not result["rated"]:
        verdict = "Insufficient evidence"
    elif score >= 70:
        verdict = "High priority for analyst review"
    elif score > 0:
        verdict = "Needs investigation"
    else:
        verdict = "No elevated signal in the available evidence"

    lines = [
        "# Siftfolio triage report", "",
        f"**Mode:** {'Offline mock fixtures' if mock else 'Live'}",
        f"**Verdict:** {verdict}",
        f"**Risk score:** {score}/100" + ("" if result["rated"] else " (unrated)"),
        f"**Scoring subject:** {_cell(subjects.get(subject, subject) or 'None')}", "",
        "## Score breakdown", "",
        "The report uses the highest-priority subject. Signals from different indicators are scored separately.",
        "",
        "| Source | Signal / 100 | Points |", "| --- | ---: | ---: |",
    ]
    for source, parts in result["sources"].items():
        signal = parts["signal"] if parts["signal"] is not None else "—"
        lines.append(f"| {_cell(source)} | {signal} | {parts['points']} |")
    lines.append(f"| Local sighting bonus | — | {result['local_sighting_points']} |")

    lines.extend(["", "## Evidence", "", "| Subject | Source | Status | Evidence |", "| --- | --- | --- | --- |"])
    for item in evidence:
        cells = [subjects.get(item.subject, item.subject), item.source, item.status, item.detail or "—"]
        lines.append("| " + " | ".join(map(_cell, cells)) + " |")
    if not evidence:
        lines.append("| — | — | — | No observations available. |")

    lines.extend(["", "## MITRE ATT&CK mapping", ""])
    if findings:
        lines.extend(["| Observation | ATT&CK | Source IP | Count | Log lines |", "| --- | --- | --- | ---: | --- |"])
        for finding in findings:
            mapping = finding.attack_id + (" (contextual)" if finding.kind.startswith("http_") else "")
            refs = ", ".join(map(str, finding.lines))
            cells = [finding.kind.replace("_", " "), mapping, finding.source_ip, finding.count, refs]
            lines.append("| " + " | ".join(map(_cell, cells)) + " |")
    else:
        lines.append("No ATT&CK mapping was established.")

    lines.extend(["", "## Recommended actions", ""])
    lines.extend(f"- {action}" for action in _recommended_actions(result, findings))
    lines.extend(["", "## Unavailable sources", ""])
    unavailable = [item for item in evidence if item.status not in {"ok", "not_found"}]
    for item in unavailable:
        label = subjects.get(item.subject, item.subject)
        lines.append(f"- {_cell(item.source)} for {_cell(label)} ({_cell(item.status)}).")
    if not unavailable:
        lines.append("None reported.")
    if notes:
        lines.extend(["", "## Run notes", ""])
        lines.extend(f"- {_cell(note)}" for note in notes)

    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"triage-{uuid4().hex}.md"
    with path.open("x", encoding="utf-8") as report:
        report.write("\n".join(lines) + "\n")
    return path
