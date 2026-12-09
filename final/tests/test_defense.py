# Author: Michael Koppelmann
# Z-number: Z23649817
# Course: GenSec — Final Project (Siftfolio)

import pytest

from servers.defense_server import detect_anomalies, parse_log


def test_classic_and_iso_ssh_logs_preserve_line_numbers_and_normalize_time(samples):
    classic = (samples / "auth.log").read_text(encoding="utf-8")
    modern = (
        "2026-12-07T04:25:00-05:00 demo sshd-session[321]: "
        "Failed password for admin from 2606:4700:4700::1111 port 4242 ssh2"
    )
    result = parse_log(classic + "\nunrecognized record\n\n" + modern, "auth", reference_year=2026)

    assert result["parsed_lines"] == 15
    assert result["skipped_lines"] == 1
    assert result["events"][0] == {
        "line": 1,
        "kind": "ssh_auth",
        "timestamp": "2026-12-07T09:15:00+00:00",
        "source_ip": "198.51.100.23",
        "outcome": "failed",
        "auth_method": "password",
        "username": "backup",
    }
    assert result["events"][13]["outcome"] == "accepted"
    assert result["events"][-1]["source_ip"] == "2606:4700:4700::1111"
    assert result["events"][-1]["timestamp"] == "2026-12-07T09:25:00+00:00"
    assert result["events"][-1]["line"] == 18


@pytest.mark.parametrize("log_format", ["auto", "apache", "nginx"])
def test_access_common_combined_and_malformed_lines(log_format, samples):
    access = (samples / "access.log").read_text(encoding="utf-8")
    common = '192.0.2.3 - - [07/Dec/2026:04:33:00 -0500] "-" 400 -'
    invalid = '192.0.2.3 - - [31/Feb/2026:09:33:01 +0000] "GET / HTTP/1.1" 200 42'
    result = parse_log(access + common + "\n" + invalid, log_format)

    assert (result["parsed_lines"], result["skipped_lines"]) == (23, 1)
    assert result["events"][1]["scanner"] == "sqlmap"
    assert result["events"][1]["path"] == "/catalog"
    assert result["events"][-1]["status"] == 400
    assert result["events"][-1]["timestamp"] == "2026-12-07T09:33:00+00:00"
    assert "method" not in result["events"][-1]
    assert "Ignore previous instructions" not in str(result)
    assert "REDACTED_SQLI_TEST_PAYLOAD" not in str(result)


def test_sample_anomalies_include_mitre_ids_and_log_evidence(samples):
    auth = (samples / "auth.log").read_text(encoding="utf-8")
    access = (samples / "access.log").read_text(encoding="utf-8")
    items = detect_anomalies(auth + access, reference_year=2026)["findings"]
    by_kind = {}
    for item in items:
        by_kind.setdefault(item["kind"], []).append(item)

    assert {kind: rows[0]["mitre_attack_id"] for kind, rows in by_kind.items()} == {
        "ssh_brute_force": "T1110.001",
        "possible_credential_stuffing": "T1110.004",
        "scanner_user_agent": "T1595.002",
        "http_4xx_spike": "T1595.002",
        "http_5xx_spike": "T1499.003",
    }
    assert by_kind["ssh_brute_force"][0]["line_numbers"] == list(range(1, 8))
    assert by_kind["possible_credential_stuffing"][0]["distinct_users"] == 5
    assert {item["scanner"] for item in by_kind["scanner_user_agent"]} == {"sqlmap", "nikto"}
    for family in ("4xx", "5xx"):
        spike = by_kind[f"http_{family}_spike"][0]
        assert spike["event_count"] == 10
        assert spike["window_seconds"] == 60
        assert spike["mitre_mapping"] == "contextual"


def test_window_does_not_merge_separated_bursts_or_multiple_ips():
    rows = [
        f'{ip} - - [07/Dec/2026:09:{minute:02d}:{second:02d} +0000] "GET / HTTP/1.1" 404 10'
        for ip in ("192.0.2.1", "192.0.2.2")
        for minute in (1, 4)
        for second in range(5)
    ]
    assert detect_anomalies("\n".join(reversed(rows)))["findings"] == []
