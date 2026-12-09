Generated for Michael Koppelmann (Z23649817)

# Siftfolio triage report

**Mode:** Offline mock fixtures
**Verdict:** Needs investigation
**Risk score:** 45/100
**Scoring subject:** Attached log

## Score breakdown

The report uses the highest-priority subject. Signals from different indicators are scored separately.

| Source | Signal / 100 | Points |
| --- | ---: | ---: |
| parse_log | — | 0 |
| extract_iocs | — | 0 |
| detect_anomalies | 45 | 45 |
| Local sighting bonus | — | 0 |

## Evidence

| Subject | Source | Status | Evidence |
| --- | --- | --- | --- |
| Attached log | parse_log | ok | Parsed lines 22, skipped lines 0. |
| Attached log | extract_iocs | ok | Eligible distinct indicators 0. |
| Attached log | detect_anomalies | ok | Parsed lines 22, skipped lines 0. Defensive findings 4. |

## MITRE ATT&CK mapping

| Observation | ATT&CK | Source IP | Count | Log lines |
| --- | --- | --- | ---: | --- |
| http 4xx spike | T1595.002 (contextual) | 198.51.100.23 | 10 | 2, 3, 4, 5, 6, 7, 8, 9, 10, 11 |
| scanner user agent | T1595.002 | 198.51.100.23 | 1 | 2 |
| scanner user agent | T1595.002 | 198.51.100.23 | 9 | 3, 4, 5, 6, 7, 8, 9, 10, 11 |
| http 5xx spike | T1499.003 (contextual) | 203.0.113.44 | 10 | 12, 13, 14, 15, 16, 17, 18, 19, 20, 21 |

## Recommended actions

- Review 4xx bursts for probing, routing errors, or legitimate client retries.
- Correlate scanner user agents with requested paths and proxy or WAF telemetry.
- Review application errors and resource metrics around the 5xx burst.
- Verify the strongest evidence in local telemetry and review proposed containment with an analyst.

## Unavailable sources

None reported.
