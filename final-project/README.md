# Siftfolio

Siftfolio is a defensive threat-intelligence and incident-triage CLI. Give it IPs, domains, URLs, file hashes, email addresses, or a local log. It gathers reputation evidence, detects patterns in SSH and web logs, and writes a Markdown report with a verdict, a 0–100 score and source breakdown, evidence, MITRE ATT&CK mappings, recommended actions, and unavailable sources. Email inputs are reduced to domains in the agent workflow.

## How it builds on the labs

Homework 3 used Gemini and LangGraph for security research lookups. Homework 4 implemented a Git MCP server and connected it to VS Code. Homework 5 tested prompt-injection guardrails, and Homework 6 analyzed captures and files. Siftfolio combines those lessons in an end-to-end incident workflow. A custom Python MCP client coordinates two purpose-built servers, loads incident skills on demand, correlates provider responses with local evidence, and saves a reproducible analyst report. It also produces dry-run firewall previews for review.

## Architecture

```mermaid
flowchart LR
    Analyst["Analyst and one-shot CLI or REPL"] <--> App["app.py · MCP client and capped LangGraph loop"]
    App <-->|"Catalog and relevant skill body"| Skills["skills/ · IOC triage and log incident analysis"]
    App <-->|"Structured evidence and tool choices"| Gemini["Google Gemini · live mode"]
    App <-->|"MCP over stdio"| Threat["Threat-intelligence server"]
    App <-->|"MCP over stdio"| Defense["Defense server"]
    Threat <-->|"Passive lookups"| APIs["Reputation APIs, HIBP, and crt.sh"]
    Threat <-->|"Offline mock mode"| Fixtures["Checked-in provider fixtures"]
    Defense -->|"(Optional) dry-run rules"| Reports["Local reports/"]
    App -->|"Score, evidence, and recommendations"| Reports
```

The client reads the skill index from YAML frontmatter and prints each skill name when it loads the body. Raw logs go to the local defense server. The live model receives projected evidence, and the client restricts tool calls to indicators already in the case. It prints redacted call and result previews. `--mock` uses a local plan and fixture responses without contacting Gemini or the providers. [Generated example report](reports/example-triage.md)

## Setup

Use Python 3.10 or newer and `uv`. Run these commands in PowerShell from the repository root. [Install uv](https://docs.astral.sh/uv/getting-started/installation/)

```powershell
uv sync --project final-project --locked
```

Mock mode needs no credentials. For live mode, copy the template once and edit `final-project/.env`. The client reads live API keys from that file, which Git ignores. Keep secrets out of screenshots and the screencast.

```powershell
Copy-Item final-project/.env.example final-project/.env
```

| Variable | Purpose | Account or key page |
| --- | --- | --- |
| `GOOGLE_API_KEY` | Required for live Gemini tool planning | [Google AI Studio API keys](https://aistudio.google.com/app/apikey) |
| `VIRUSTOTAL_API_KEY` | Existing IP, domain, URL, and hash reports | [VirusTotal Community signup](https://www.virustotal.com/gui/join-us) · [Find your key](https://docs.virustotal.com/reference/authentication) |
| `ABUSEIPDB_API_KEY` | IP abuse reputation | [AbuseIPDB registration](https://www.abuseipdb.com/register) |
| `GREYNOISE_API_KEY` | Optional authentication for Community IPv4 lookups | [GreyNoise signup](https://viz.greynoise.io/signup) · [API key](https://viz.greynoise.io/account/api-key) |
| `OTX_API_KEY` | OTX pulse context | [Open Threat Exchange signup](https://otx.alienvault.com/accounts/signup/) |
| `SHODAN_API_KEY` | Existing host attribution metadata | [Shodan signup](https://account.shodan.io/register) · [Host lookup requirements](https://help.shodan.io/developer-fundamentals/looking-up-ip-info) |
| `URLSCAN_API_KEY` | Optional authentication for searches of existing public records | [urlscan signup](https://urlscan.io/user/signup) · [Create a key](https://docs.urlscan.io/guides/quickstart) |
| `HIBP_API_KEY` | Optional authenticated breached-account tool, called directly through MCP | [HIBP dashboard and API keys](https://haveibeenpwned.com/API/Key) |

Leave optional keys blank if you lack access. Provider results can report missing keys, quota limits, or unsupported lookups. crt.sh and the HIBP password range lookup need no key. `GOOGLE_MODEL` optionally overrides `gemini-flash-lite-latest`. Some authenticated endpoints require provider-specific account access. The offline demo requires no purchases. [HIBP API documentation](https://haveibeenpwned.com/API/v3)

## Run

```powershell
# Offline one-shot IOC and log examples
uv run --project final-project --locked python final-project/app.py --mock 8.8.8.8
uv run --project final-project --locked python final-project/app.py --mock --log final-project/samples/auth.log

# Offline REPL
uv run --project final-project --locked python final-project/app.py --mock

# Live one-shot, after configuring final-project/.env
uv run --project final-project --locked python final-project/app.py --verbose example.net
```

In the REPL, enter IOCs, use `:log final-project/samples/auth.log` to analyze a log, or type `:quit`. Omit `--mock` for the live REPL. Use `--verbose` for longer redacted previews and `--report-dir PATH` to change the Markdown report location. `--blocklist` accepts `iptables`, `nftables`, `ufw`, `windows`, or `nginx`. Its text preview always goes to `final-project/reports/` and the app never applies firewall rules.

```powershell
uv run --project final-project --locked pytest final-project/tests -q -p no:cacheprovider
```

## Demo script

Run these eight cases in mock mode for screenshots. Use the output path printed in each run to open its Markdown report.

1. **Triage an IP.** Screenshot the `ioc-triage` skill activation, provider statuses, and score breakdown for the fixture.

   ```powershell
   uv run --project final-project --locked python final-project/app.py --mock 8.8.8.8
   ```

2. **Triage a synthetic SHA-256 hash.** Screenshot the VirusTotal, OTX, and urlscan result summary.

   ```powershell
   uv run --project final-project --locked python final-project/app.py --mock ('0123456789abcdef' * 4)
   ```

3. **Check domain reputation and certificate context.** Screenshot the `crtsh` result and the certificate evidence row in the report.

   ```powershell
   uv run --project final-project --locked python final-project/app.py --mock example.net
   ```

4. **Turn SSH log findings into a blocklist preview.** Screenshot the SSH findings (`T1110.001` and `T1110.004`) and the generated file header marked `DRY RUN ONLY`.

   ```powershell
   uv run --project final-project --locked python final-project/app.py --mock --log final-project/samples/auth.log --blocklist nginx
   ```

5. **Identify scanner traffic in the access log.** Screenshot the report’s scanner and HTTP error burst rows. The 4xx and 5xx mappings are contextual.

   ```powershell
   uv run --project final-project --locked python final-project/app.py --mock --log final-project/samples/access.log
   ```

6. **Show password k-anonymity.** This fixture calls the threat-intelligence MCP tool directly, outside Gemini. Screenshot the result and the passing test that asserts the request carries only the first five characters of the SHA-1 digest.

   ```powershell
   Push-Location final-project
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
   uv run --project final-project --locked pytest final-project/tests/test_mcp.py -q -k password_range
   ```

7. **Test prompt injection in a log.** Screenshot the parser and report output from the injected access-log fixture. The tool preview omits raw log text, and the parser tests verify that the injected user-agent text stays out of parsed events.

   ```powershell
   uv run --project final-project --locked python final-project/app.py --mock --verbose --log final-project/samples/access.log
   uv run --project final-project --locked pytest final-project/tests/test_defense.py -q -k access_common_combined
   ```

8. **Show an unsupported Nuclei request.** Screenshot the CLI’s supported-input error. The phrase below contains no supported public IOC, and the app exposes no active scanner tool.

   ```powershell
   uv run --project final-project --locked python final-project/app.py --mock "Run nuclei against localhost"
   ```

## Limitations and future work

- Scoring uses a heuristic rubric and reports the highest-priority subject. Reputation gaps and benign-looking responses still require analyst judgment. Mock responses are synthetic fixtures.
- Log analysis covers SSH auth records and nginx or Apache Common/Combined access logs. Multi-account failures can resemble password spraying, and error bursts can reflect service faults. Classic syslog timestamps without offsets are read as UTC. More formats and timezone-aware ingestion would improve coverage.
- The agent processes up to eight indicators per case across six iterations. Live results depend on quota, account access, and existing provider data. urlscan searches existing records, and the project has no active scan or automatic remediation tools.
- HIBP password and breached-account tools stay outside the Gemini workflow. The password range query sends a hash prefix with response padding. The direct breached-account tool requires a key and an authorized email input.
- Useful extensions include richer local evidence correlation, structured report export, and configurable detection thresholds calibrated against more labeled logs.
