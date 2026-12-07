# Siftfolio triage report

**Mode:** Offline mock fixtures
**Verdict:** High priority for analyst review
**Risk score:** 75/100
**Scoring subject:** Attached log

## Score breakdown

The report uses the highest-priority subject. Signals from different indicators are scored separately.

| Source | Signal / 100 | Points |
| --- | ---: | ---: |
| parse_log | — | 0 |
| extract_iocs | — | 0 |
| detect_anomalies | 75 | 75 |
| Local sighting bonus | — | 0 |

## Evidence

| Subject | Source | Status | Evidence |
| --- | --- | --- | --- |
| Attached log | parse_log | ok | Parsed lines 14, skipped lines 0. |
| Attached log | extract_iocs | ok | Eligible distinct indicators 0. |
| Attached log | detect_anomalies | ok | Parsed lines 14, skipped lines 0. Defensive findings 2. |
| ip 8[.]8[.]8[.]8 | abuseipdb | ok | Abuse confidence 65%. Reports 18. |
| ip 8[.]8[.]8[.]8 | greynoise | ok | Classification unknown. |
| ip 8[.]8[.]8[.]8 | otx | ok | Associated pulses 1. |
| ip 8[.]8[.]8[.]8 | shodan | ok | Context only. |
| ip 8[.]8[.]8[.]8 | urlscan | ok | Existing archived results returned 1. |
| ip 8[.]8[.]8[.]8 | virustotal | ok | Malicious detections 4, suspicious detections 1. |

## MITRE ATT&CK mapping

| Observation | ATT&CK | Source IP | Count | Log lines |
| --- | --- | --- | ---: | --- |
| ssh brute force | T1110.001 | 198.51.100.23 | 7 | 1, 2, 3, 4, 5, 6, 7 |
| possible credential stuffing | T1110.004 | 203.0.113.44 | 6 | 8, 9, 10, 11, 12, 13 |

## Recommended actions

- Review adjacent SSH successes and confirm the affected account and source.
- Correlate multi-account failures with identity logs and verify MFA coverage.
- Verify the strongest evidence in local telemetry and review proposed containment with an analyst.

## Unavailable sources

None reported.
