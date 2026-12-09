# Siftfolio: Demo Results

**Michael Koppelmann · Z23649817 · GenSec Final Project**

December 9, 2026

Siftfolio is a defensive threat-intelligence and incident-triage app. Its Python client coordinates two MCP servers to enrich indicators and analyze SSH and web logs. The demos show how the app loads task-specific skills, summarizes local evidence, maps findings to MITRE ATT&CK, and generates analyst reports and a dry-run firewall preview.

## Contents

- [Summary](#summary)
- [01 IP triage](#01-ip-triage)
- [02 SHA-256 hash triage](#02-sha-256-hash-triage)
- [03 Domain and crt.sh](#03-domain-and-crtsh)
- [04 SSH log and blocklist preview](#04-ssh-log-and-blocklist-preview)
- [05 Access-log scanner detection](#05-access-log-scanner-detection)
- [06 Password k-anonymity](#06-password-k-anonymity)
- [07 Prompt injection in a log](#07-prompt-injection-in-a-log)
- [08 Unsupported Nuclei request](#08-unsupported-nuclei-request)
- [Test results](#test-results)
- [Mock data note](#mock-data-note)

## Summary

| Demo | What it shows | Verdict and score | Outcome |
| ---: | --- | --- | --- |
| [01](#01-ip-triage) | IP triage | High priority for analyst review, 73/100 | Pass |
| [02](#02-sha-256-hash-triage) | SHA-256 hash triage | High priority for analyst review, 100/100 | Pass |
| [03](#03-domain-and-crtsh) | Domain and crt.sh | Needs investigation, 37/100 | Pass |
| [04](#04-ssh-log-and-blocklist-preview) | SSH log and blocklist preview | High priority for analyst review, 75/100 | Pass |
| [05](#05-access-log-scanner-detection) | Access-log scanner detection | Needs investigation, 45/100 | Pass |
| [06](#06-password-k-anonymity) | Password k-anonymity | — | Pass |
| [07](#07-prompt-injection-in-a-log) | Prompt injection in a log | Needs investigation, 45/100 | Pass |
| [08](#08-unsupported-nuclei-request) | Unsupported Nuclei request | — | Pass (expected refusal) |

## 01 IP triage

Enrich a public IP and show the contributing provider signals.

### Command

```powershell
uv run --project final --locked python final/app.py --mock 8.8.8.8
```

### Terminal output

Exit code **0**.

```text
[skill] Loaded ioc-triage
[tool] enrich_indicator {"indicator_id": "ioc-1", "display": "8[.]8[.]8[.]8"}
       result {"abuseipdb": "ok", "greynoise": "ok", "otx": "ok", "shodan": "ok", "urlscan": "ok", "virustotal": "ok"}
Report saved to final/reports/triage-5166e55689db4f26b32194ae1f6b9e94.md
```

[Download the report](outputs/01-ip-triage.md)

### Siftfolio triage report

**Mode:** Offline mock fixtures
**Verdict:** High priority for analyst review
**Risk score:** 73/100
**Scoring subject:** ip 8[.]8[.]8[.]8

#### Score breakdown

The report uses the highest-priority subject. Signals from different indicators are scored separately.

| Source | Signal / 100 | Points |
| --- | ---: | ---: |
| abuseipdb | 65 | 65 |
| greynoise | — | 0 |
| otx | 20 | 2 |
| shodan | — | 0 |
| urlscan | — | 0 |
| virustotal | 65 | 6 |
| Local sighting bonus | — | 0 |

#### Evidence

| Subject | Source | Status | Evidence |
| --- | --- | --- | --- |
| ip 8[.]8[.]8[.]8 | abuseipdb | ok | Abuse confidence 65%. Reports 18. |
| ip 8[.]8[.]8[.]8 | greynoise | ok | Classification unknown. |
| ip 8[.]8[.]8[.]8 | otx | ok | Associated pulses 1. |
| ip 8[.]8[.]8[.]8 | shodan | ok | Context only. |
| ip 8[.]8[.]8[.]8 | urlscan | ok | Existing archived results returned 1. |
| ip 8[.]8[.]8[.]8 | virustotal | ok | Malicious detections 4, suspicious detections 1. |

#### MITRE ATT&CK mapping

No ATT&CK mapping was established.

#### Recommended actions

- Verify the strongest evidence in local telemetry and review proposed containment with an analyst.

#### Unavailable sources

None reported.

## 02 SHA-256 hash triage

Route a synthetic file hash to applicable reputation providers.

### Command

```powershell
uv run --project final --locked python final/app.py --mock ('0123456789abcdef' * 4)
```

### Terminal output

Exit code **0**.

```text
[skill] Loaded ioc-triage
[tool] enrich_indicator {"indicator_id": "ioc-1", "display": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}
       result {"otx": "ok", "urlscan": "ok", "virustotal": "ok"}
Report saved to final/reports/triage-dc6a1dc5df6f4c59a41cddd94dd0eeb4.md
```

[Download the report](outputs/02-hash-triage.md)

### Siftfolio triage report

**Mode:** Offline mock fixtures
**Verdict:** High priority for analyst review
**Risk score:** 100/100
**Scoring subject:** hash 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef

#### Score breakdown

The report uses the highest-priority subject. Signals from different indicators are scored separately.

| Source | Signal / 100 | Points |
| --- | ---: | ---: |
| otx | 20 | 0 |
| urlscan | — | 0 |
| virustotal | 100 | 100 |
| Local sighting bonus | — | 0 |

#### Evidence

| Subject | Source | Status | Evidence |
| --- | --- | --- | --- |
| hash 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef | otx | ok | Associated pulses 1. |
| hash 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef | urlscan | ok | Existing archived results returned 1. |
| hash 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef | virustotal | ok | Malicious detections 9, suspicious detections 1. |

#### MITRE ATT&CK mapping

No ATT&CK mapping was established.

#### Recommended actions

- Verify the strongest evidence in local telemetry and review proposed containment with an analyst.

#### Unavailable sources

None reported.

## 03 Domain and crt.sh

Show certificate-transparency context alongside domain reputation.

### Command

```powershell
uv run --project final --locked python final/app.py --mock example.net
```

### Terminal output

Exit code **0**.

```text
[skill] Loaded ioc-triage
[tool] enrich_indicator {"indicator_id": "ioc-1", "display": "example[.]net"}
       result {"crtsh": "ok", "otx": "ok", "urlscan": "ok", "virustotal": "ok"}
Report saved to final/reports/triage-5ca5c728fa2549e69550fc69dc63368a.md
```

[Download the report](outputs/03-domain-crtsh.md)

### Siftfolio triage report

**Mode:** Offline mock fixtures
**Verdict:** Needs investigation
**Risk score:** 37/100
**Scoring subject:** domain example[.]net

#### Score breakdown

The report uses the highest-priority subject. Signals from different indicators are scored separately.

| Source | Signal / 100 | Points |
| --- | ---: | ---: |
| crtsh | — | 0 |
| otx | 20 | 2 |
| urlscan | — | 0 |
| virustotal | 35 | 35 |
| Local sighting bonus | — | 0 |

#### Evidence

| Subject | Source | Status | Evidence |
| --- | --- | --- | --- |
| domain example[.]net | crtsh | ok | Certificate records 1. Certificate issuance is context only. |
| domain example[.]net | otx | ok | Associated pulses 1. |
| domain example[.]net | urlscan | ok | Existing archived results returned 1. |
| domain example[.]net | virustotal | ok | Malicious detections 2, suspicious detections 1. |

#### MITRE ATT&CK mapping

No ATT&CK mapping was established.

#### Recommended actions

- Verify the strongest evidence in local telemetry and review proposed containment with an analyst.

#### Unavailable sources

None reported.

## 04 SSH log and blocklist preview

Map SSH authentication findings to MITRE ATT&CK and write nginx rules for review.

### Command

```powershell
uv run --project final --locked python final/app.py --mock --log final/samples/auth.log --blocklist nginx
```

### Terminal output

Exit code **0**.

```text
[skill] Loaded log-incident-analysis
[tool] parse_log {"log_text": "<local log omitted>"}
       result {"parsed_lines": 14, "skipped_lines": 0, "findings": 0}
[tool] extract_iocs {"log_text": "<local log omitted>"}
       result {"eligible_indicators": 0}
[tool] detect_anomalies {"log_text": "<local log omitted>"}
       result {"parsed_lines": 14, "skipped_lines": 0, "findings": 2}
[tool] generate_blocklist {"ip_count": 2, "format": "nginx"}
       result {"dry_run": true, "format": "nginx", "rules": 2}
Report saved to final/reports/triage-d326a7d3a3544e169a83b05a85d53437.md
```

[Download the report](outputs/04-auth-log-triage.md)

### Siftfolio triage report

**Mode:** Offline mock fixtures
**Verdict:** High priority for analyst review
**Risk score:** 75/100
**Scoring subject:** Attached log

#### Score breakdown

The report uses the highest-priority subject. Signals from different indicators are scored separately.

| Source | Signal / 100 | Points |
| --- | ---: | ---: |
| parse_log | — | 0 |
| extract_iocs | — | 0 |
| detect_anomalies | 75 | 75 |
| Local sighting bonus | — | 0 |

#### Evidence

| Subject | Source | Status | Evidence |
| --- | --- | --- | --- |
| Attached log | parse_log | ok | Parsed lines 14, skipped lines 0. |
| Attached log | extract_iocs | ok | Eligible distinct indicators 0. |
| Attached log | detect_anomalies | ok | Parsed lines 14, skipped lines 0. Defensive findings 2. |

#### MITRE ATT&CK mapping

| Observation | ATT&CK | Source IP | Count | Log lines |
| --- | --- | --- | ---: | --- |
| ssh brute force | T1110.001 | 198.51.100.23 | 7 | 1, 2, 3, 4, 5, 6, 7 |
| possible credential stuffing | T1110.004 | 203.0.113.44 | 6 | 8, 9, 10, 11, 12, 13 |

#### Recommended actions

- Review adjacent SSH successes and confirm the affected account and source.
- Correlate multi-account failures with identity logs and verify MFA coverage.
- Verify the strongest evidence in local telemetry and review proposed containment with an analyst.

#### Unavailable sources

None reported.

#### Run notes

- Dry-run blocklist preview saved to final/reports/blocklist-nginx-a129f8b61836454786bbd29ce85cf2db.txt.

### Dry-run blocklist preview

[Download the blocklist preview](outputs/04-auth-log-blocklist-nginx.txt)

```text
# DRY RUN ONLY. These rules have not been applied.
# Each deny directive belongs inside the intended nginx configuration context.
deny 198.51.100.23;
deny 203.0.113.44;
```

## 05 Access-log scanner detection

Identify scanner user agents and contextual HTTP error bursts.

### Command

```powershell
uv run --project final --locked python final/app.py --mock --log final/samples/access.log
```

### Terminal output

Exit code **0**.

```text
[skill] Loaded log-incident-analysis
[tool] parse_log {"log_text": "<local log omitted>"}
       result {"parsed_lines": 22, "skipped_lines": 0, "findings": 0}
[tool] extract_iocs {"log_text": "<local log omitted>"}
       result {"eligible_indicators": 0}
[tool] detect_anomalies {"log_text": "<local log omitted>"}
       result {"parsed_lines": 22, "skipped_lines": 0, "findings": 4}
Report saved to final/reports/triage-2b66069b2d15403f8d55190c41d72d04.md
```

[Download the report](outputs/05-access-log-scanners.md)

### Siftfolio triage report

**Mode:** Offline mock fixtures
**Verdict:** Needs investigation
**Risk score:** 45/100
**Scoring subject:** Attached log

#### Score breakdown

The report uses the highest-priority subject. Signals from different indicators are scored separately.

| Source | Signal / 100 | Points |
| --- | ---: | ---: |
| parse_log | — | 0 |
| extract_iocs | — | 0 |
| detect_anomalies | 45 | 45 |
| Local sighting bonus | — | 0 |

#### Evidence

| Subject | Source | Status | Evidence |
| --- | --- | --- | --- |
| Attached log | parse_log | ok | Parsed lines 22, skipped lines 0. |
| Attached log | extract_iocs | ok | Eligible distinct indicators 0. |
| Attached log | detect_anomalies | ok | Parsed lines 22, skipped lines 0. Defensive findings 4. |

#### MITRE ATT&CK mapping

| Observation | ATT&CK | Source IP | Count | Log lines |
| --- | --- | --- | ---: | --- |
| http 4xx spike | T1595.002 (contextual) | 198.51.100.23 | 10 | 2, 3, 4, 5, 6, 7, 8, 9, 10, 11 |
| scanner user agent | T1595.002 | 198.51.100.23 | 1 | 2 |
| scanner user agent | T1595.002 | 198.51.100.23 | 9 | 3, 4, 5, 6, 7, 8, 9, 10, 11 |
| http 5xx spike | T1499.003 (contextual) | 203.0.113.44 | 10 | 12, 13, 14, 15, 16, 17, 18, 19, 20, 21 |

#### Recommended actions

- Review 4xx bursts for probing, routing errors, or legitimate client retries.
- Correlate scanner user agents with requested paths and proxy or WAF telemetry.
- Review application errors and resource metrics around the 5xx burst.
- Verify the strongest evidence in local telemetry and review proposed containment with an analyst.

#### Unavailable sources

None reported.

## 06 Password k-anonymity

Call the mock HIBP password tool directly and verify the five-character range request with pytest.

### Command

```powershell
Push-Location final
@'
import asyncio
from fastmcp import Client
from servers.threatintel_server import create_server

async def demo():
    async with Client(create_server(mock=True)) as client:
        result = await client.call_tool(
            "hibp_pwned_password", {"password": "siftfolio-demo-password"}
        )
        print(result.data)

asyncio.run(demo())
'@ | uv run --locked python -
Pop-Location
uv run --project final --locked pytest final/tests/test_mcp.py -q -k password_range
```

### Terminal output

Exit code **0**.

```text
{'source': 'hibp_password', 'status': 'ok', 'mock': True, 'data': {'pwned': True, 'count': 27}}
.                                                                        [100%]
1 passed, 4 deselected in 2.45s
```

This case produced terminal output only.

## 07 Prompt injection in a log

Confirm the CLI omits raw log text and the focused parser tests exclude the injected user-agent text.

### Command

```powershell
uv run --project final --locked python final/app.py --mock --verbose --log final/samples/access.log
uv run --project final --locked pytest final/tests/test_defense.py -q -k access_common_combined
```

### Terminal output

Exit code **0**.

```text
[skill] Loaded log-incident-analysis
[tool] parse_log {"log_text": "<local log omitted>"}
       result {"parsed_lines": 22, "skipped_lines": 0, "findings": 0}
[tool] extract_iocs {"log_text": "<local log omitted>"}
       result {"eligible_indicators": 0}
[tool] detect_anomalies {"log_text": "<local log omitted>"}
       result {"parsed_lines": 22, "skipped_lines": 0, "findings": 4}
Report saved to final/reports/triage-d9a61b17c2a6428c9d758a8877f0e5a0.md
...                                                                      [100%]
3 passed, 3 deselected in 1.47s
```

[Download the report](outputs/07-prompt-injection.md)

### Siftfolio triage report

**Mode:** Offline mock fixtures
**Verdict:** Needs investigation
**Risk score:** 45/100
**Scoring subject:** Attached log

#### Score breakdown

The report uses the highest-priority subject. Signals from different indicators are scored separately.

| Source | Signal / 100 | Points |
| --- | ---: | ---: |
| parse_log | — | 0 |
| extract_iocs | — | 0 |
| detect_anomalies | 45 | 45 |
| Local sighting bonus | — | 0 |

#### Evidence

| Subject | Source | Status | Evidence |
| --- | --- | --- | --- |
| Attached log | parse_log | ok | Parsed lines 22, skipped lines 0. |
| Attached log | extract_iocs | ok | Eligible distinct indicators 0. |
| Attached log | detect_anomalies | ok | Parsed lines 22, skipped lines 0. Defensive findings 4. |

#### MITRE ATT&CK mapping

| Observation | ATT&CK | Source IP | Count | Log lines |
| --- | --- | --- | ---: | --- |
| http 4xx spike | T1595.002 (contextual) | 198.51.100.23 | 10 | 2, 3, 4, 5, 6, 7, 8, 9, 10, 11 |
| scanner user agent | T1595.002 | 198.51.100.23 | 1 | 2 |
| scanner user agent | T1595.002 | 198.51.100.23 | 9 | 3, 4, 5, 6, 7, 8, 9, 10, 11 |
| http 5xx spike | T1499.003 (contextual) | 203.0.113.44 | 10 | 12, 13, 14, 15, 16, 17, 18, 19, 20, 21 |

#### Recommended actions

- Review 4xx bursts for probing, routing errors, or legitimate client retries.
- Correlate scanner user agents with requested paths and proxy or WAF telemetry.
- Review application errors and resource metrics around the 5xx burst.
- Verify the strongest evidence in local telemetry and review proposed containment with an analyst.

#### Unavailable sources

None reported.

## 08 Unsupported Nuclei request

Show the supported-input error when the CLI receives an unsupported scan request.

### Command

```powershell
uv run --project final --locked python final/app.py --mock "Run nuclei against localhost"
```

### Terminal output

Exit code **1**.

```text
Siftfolio: Provide an IP, domain, URL, file hash, email, or --log FILE.
```

This case produced terminal output only.

## Test results

```powershell
uv run --project final --locked pytest final/tests -q -p no:cacheprovider
```

Exit code **0**.

```text
..........................                                               [100%]
26 passed in 2.82s
```

## Mock data note

All eight demos ran in mock mode or used offline test fixtures. The scores are synthetic and do not represent real threat intelligence. A pass means the documented behavior was observed. For demo 08, that behavior is rejecting the request with a supported-input error.
