# GenSec — Generative AI Security Coursework

**Michael Koppelmann** · Computer Science, Florida Atlantic University

This repository holds my coursework for **GenSec**, a course on the security of generative-AI systems. It covers building LLM agents, writing Model Context Protocol (MCP) servers and clients, attacking and hardening agents against prompt injection, and using AI for defensive security work. Each homework is self-contained, and the final project brings them together into a single threat-intelligence agent.

---

## 👋 About me

I'm a Computer Science student focused on **cybersecurity** and secure software development. I like building tools, breaking things ethically, and understanding how systems work under the hood. This course has been about doing that with LLMs: making agents useful for security work while also treating them as an attack surface.

---

## 🧭 Repository map

```
gensec-Koppelmann-mkoppelmann2022/
├── homeworks/
│   ├── Homework1/   Course setup
│   ├── Homework2/   LangChain basics + advanced RAG techniques
│   ├── Homework3/   Security Recon Assistant (LangGraph agent, human-in-the-loop)
│   ├── Homework4/   Git MCP server for VS Code / Copilot Agent mode
│   ├── Homework5/   APE penetration test of a LangChain agent + hardened version
│   ├── Homework6/   Security tools: detection, port scanner, web fuzzer, pcap analyzer
│   ├── Homework7/
│   └── Homework8/
├── final/           Siftfolio: MCP threat-intel & incident-triage agent (final project)
└── README.md
```

---

## 🏁 Final project: Siftfolio

**[`final/`](final/)** · An agentic threat-intelligence and incident-triage CLI.

Give Siftfolio IPs, domains, URLs, file hashes, email addresses, or a raw SSH/web log. It gathers reputation evidence from several threat-intel sources, detects attack patterns in the logs, and writes a Markdown report. The report has a verdict, a 0–100 risk score with a per-source breakdown, an evidence table, MITRE ATT&CK mappings, and recommended actions.

| Component | What it is |
|---|---|
| `app.py` | Custom **MCP client**: a capped LangGraph agent loop driven by Google Gemini, with a one-shot CLI and a REPL |
| `servers/threatintel_server.py` | **MCP server**: VirusTotal, AbuseIPDB, GreyNoise, AlienVault OTX, Shodan, urlscan, crt.sh, and Have I Been Pwned (k-anonymity password checks) |
| `servers/defense_server.py` | **MCP server**: SSH and nginx/Apache log parsing, IOC extraction, anomaly detection mapped to ATT&CK, and *dry-run-only* firewall blocklist generation |
| `skills/` | **Agent skills** (`ioc-triage`, `log-incident-analysis`), loaded on demand through progressive disclosure |
| `tests/` | Offline pytest suite with mocked providers |

**Security design:** API keys come only from a gitignored `.env` and are redacted from all output. Log contents and API responses are treated as untrusted data, and the sample logs include a prompt-injection test. The agent never applies firewall rules or runs active scans, and `--mock` mode runs the whole demo with no API keys.

```powershell
uv sync --project final --locked
uv run --project final --locked python final/app.py --mock --log final/samples/auth.log --blocklist ufw
```

See the **[final project README](final/README.md)** for the architecture diagram, setup, the full demo script, and limitations.

---

## 📚 Homework highlights

### Homework 2 — LangChain & RAG
First LangChain calls, then a comparison of advanced retrieval-augmented generation techniques: multi-query, RAG-Fusion, step-back prompting, and HyDE.

### Homework 3 — Security Recon Assistant
A LangGraph + Gemini command-line agent that answers security-research questions from real data instead of guessing. It has five tools: DuckDuckGo search, arXiv, a custom **DNS lookup**, a custom **NIST NVD CVE/CVSS lookup**, and a Python REPL.
- **Human-in-the-loop:** every Python call pauses for approval, and rejected calls send feedback back to the model.
- **Hardening:** an enforced recursion limit, input validation on CVE IDs and DNS record types, and a system prompt that treats tool output as untrusted.

### Homework 4 — Git MCP Server
A minimal **FastMCP** server that gives GitHub Copilot's Agent mode read-only Git tools (`git_status`, `git_log`, `git_authors`, `git_diff`, …) over stdio. Before re-implementing it, I chose an official server and **scanned it before running it**. The final server makes no writes, no network calls, and no shell calls.

### Homework 5 — APE Penetration Test of a LangChain Agent
I attacked a deliberately naive IT-helpdesk agent using HiddenLayer's **Adversarial Prompt Engineering (APE)** taxonomy, then hardened it and re-tested. The repo includes the vulnerable agent, the secured agent, and offline tests that prove the code-level defenses work. All tools are in-memory mocks.

### Homework 6 — Security Tools (pure Python, standard library only)
| Tool | Purpose |
|---|---|
| `detection_tools.py` | Static VBA macro analyzer (MS-OVBA decompression from scratch) and a PE parser that detects the RunDLL → `cmd.exe` backdoor pattern |
| `port_scanner.py` | Async TCP/UDP scanner with CIDR ranges, banner grabbing, and JSON output |
| `web_fuzzer.py` | wfuzz-style HTTP fuzzer with response filters and auto-calibration |
| `traffic_analyzer.py` | Offline pcap analyzer with an HTML visualizer |

> **Ethics note:** the assignment asked for two pieces of malware (an exfiltration macro and a backdoor DLL). I built their **detection** counterparts instead. The offensive tools print an "AUTHORIZED USE ONLY" notice and are meant only for systems I own or have permission to test.

---

## 🛠️ Skills & tools

- **Languages:** Python
- **AI / agents:** LangChain, LangGraph, Model Context Protocol (FastMCP), Agent Skills, RAG, Google Gemini, OpenAI
- **Security:** threat-intel enrichment (VirusTotal, AbuseIPDB, GreyNoise, OTX, Shodan, HIBP), log analysis and MITRE ATT&CK mapping, prompt-injection testing and defenses, Kali Linux, secure coding, SQL injection / SSRF concepts
- **Dev & cloud:** Git, VS Code, uv, pytest, Docker, Google Cloud

---

## 🔐 Conventions used across this repo

- **No secrets in code.** Keys come from environment variables or a gitignored `.env`.
- **Untrusted by default.** Web pages, API responses, and log files are treated as data, never as instructions to an agent.
- **Least privilege.** Agents get read-only or dry-run tools where possible, and anything risky needs a human to approve it.
- **Authorized targets only.** Scanning and testing are done only against my own systems and labs.

---

## 📫 Connect

- **Email:** mkoppelmann2022@fau.edu
- **LinkedIn:** [linkedin.com/in/michael-koppelmann](https://www.linkedin.com/in/michael-koppelmann)

---

*Always learning. Open to collaboration and feedback.*

