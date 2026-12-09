# Author: Michael Koppelmann
# Z-number: Z23649817
# Course: GenSec — Final Project (Siftfolio)

import asyncio
import hashlib
import json
from pathlib import Path

import httpx
from fastmcp import Client
from pydantic import SecretStr

from lib.http import ThreatIntelHTTP
from servers import defense_server, threatintel_server


def test_password_range_only_sends_five_hash_characters(monkeypatch, caplog):
    password = "synthetic-fixture-only-for-prefix-test"
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    requests = []
    monkeypatch.setattr(threatintel_server, "load_api_keys", lambda: {})

    def respond(request):
        requests.append(request)
        body = f"{'0' * 35}:0\n{digest[5:]}:123\n"
        return httpx.Response(200, text=body)

    with ThreatIntelHTTP(transport=httpx.MockTransport(respond)) as http:
        intel = threatintel_server.ThreatIntel(False, http, cache=None)
        result = intel.hibp_pwned_password(SecretStr(password))

    request, = requests
    assert request.method == "GET"
    assert request.url == f"https://api.pwnedpasswords.com/range/{digest[:5]}"
    assert request.headers["add-padding"] == "true"
    assert request.content == b""
    wire_view = str(request.url) + str(request.headers)
    assert password not in wire_view and digest[5:] not in wire_view
    assert password not in caplog.text and password not in json.dumps(result)
    assert result["data"] == {"pwned": True, "count": 123}


def test_every_threatintel_tool_uses_offline_fixtures():
    cases = {
        "vt_lookup": ({"indicator": "8.8.8.8"}, "virustotal"),
        "abuseipdb_check": ({"ip": "8.8.8.8"}, "abuseipdb"),
        "greynoise_lookup": ({"ip": "8.8.8.8"}, "greynoise"),
        "otx_lookup": ({"indicator": "https://example.net/login"}, "otx"),
        "shodan_host": ({"ip": "8.8.8.8"}, "shodan"),
        "urlscan_search": ({"indicator": "https://example.net/login"}, "urlscan"),
        "hibp_pwned_password": ({"password": "siftfolio-demo-password"}, "hibp_password"),
        "hibp_breached_account": ({"email": "demo@example.net"}, "hibp_account"),
        "crtsh_lookup": ({"domain": "example.net"}, "crtsh"),
        "enrich_indicator": ({"indicator": "8.8.8.8"}, "enrichment"),
    }

    async def check():
        async with Client(threatintel_server.create_server(mock=True)) as client:
            assert {tool.name for tool in await client.list_tools()} == set(cases)
            for name, (arguments, source) in cases.items():
                result = (await client.call_tool(name, arguments)).data
                assert result["mock"] is True
                assert (result["status"], result["source"]) == ("ok", source), (name, result)
                if name == "hibp_pwned_password":
                    assert result["data"] == {"pwned": True, "count": 27}
                if name == "enrich_indicator":
                    assert set(result["results"]) == {
                        "virustotal", "abuseipdb", "greynoise", "otx", "shodan", "urlscan",
                    }
                    assert all(item["status"] == "ok" for item in result["results"].values())
                    assert result["lookup_value"] == "8[.]8[.]8[.]8"

    asyncio.run(check())


def test_email_enrichment_only_calls_hibp_when_requested():
    async def check():
        async with Client(threatintel_server.create_server(mock=True)) as client:
            args = {"indicator": "demo@example.net"}
            default = (await client.call_tool("enrich_indicator", args)).data
            opted_in = (await client.call_tool(
                "enrich_indicator", args | {"include_account_breaches": True}
            )).data
            assert "hibp_account" not in default["results"]
            assert opted_in["results"]["hibp_account"]["status"] == "ok"
            assert "demo@" not in json.dumps(opted_in)

    asyncio.run(check())


def test_missing_hibp_key_skips_http(monkeypatch):
    monkeypatch.setattr(threatintel_server, "load_api_keys", lambda: {})
    with ThreatIntelHTTP() as http:
        intel = threatintel_server.ThreatIntel(False, http, cache=None)
        result = intel.hibp_breached_account("demo@example.net")
    assert result["status"] == "missing_key"
    assert "requires HIBP key" in result["message"]


def test_every_defense_tool_runs_locally(samples, tmp_path, monkeypatch):
    directory = tmp_path / "reports"
    monkeypatch.setattr(defense_server, "_REPORTS", directory)
    auth = (samples / "auth.log").read_text(encoding="utf-8")
    formats = {
        "iptables": ("iptables -A INPUT", "ip6tables -A INPUT"),
        "nftables": ("ip saddr 198.51.100.23", "ip6 saddr 2001:db8::23"),
        "ufw": ("ufw deny from 198.51.100.23", "ufw deny from 2001:db8::23"),
        "windows": ("-RemoteAddress '198.51.100.23'", "-RemoteAddress '2001:db8::23'"),
        "nginx": ("deny 198.51.100.23;", "deny 2001:db8::23;"),
    }

    async def check():
        async with Client(defense_server.mcp) as client:
            assert {tool.name for tool in await client.list_tools()} == {
                "parse_log", "extract_iocs", "detect_anomalies", "generate_blocklist",
            }
            args = {"log_text": auth, "reference_year": 2026}
            parsed = (await client.call_tool("parse_log", args)).data
            assert parsed["parsed_lines"] == 14
            detected = (await client.call_tool("detect_anomalies", args)).data
            assert {finding["mitre_attack_id"] for finding in detected["findings"]} == {
                "T1110.001", "T1110.004",
            }
            iocs = (await client.call_tool("extract_iocs", {
                "log_text": "8[.]8[.]8[.]8 10.0.0.1\n8.8.8.8 API_KEY=fake-key.example.net",
            })).data
            assert iocs["indicators"] == [{
                "kind": "ip", "value": "8.8.8.8", "defanged": "8[.]8[.]8[.]8",
                "lines_seen": 2, "line_numbers": [1, 2],
            }]
            for format_name, expected in formats.items():
                result = (await client.call_tool("generate_blocklist", {
                    "format": format_name, "ips": ["198.51.100.23", "2001:db8::23", "198.51.100.23"],
                })).data
                assert result["dry_run"] is True
                assert result["rule_count"] == 2
                destination = Path(result["report"])
                assert destination.parent == Path("final/reports")
                preview = (directory / destination.name).read_text(encoding="utf-8")
                assert preview.startswith("# DRY RUN ONLY.")
                assert all(rule in preview for rule in expected)

    asyncio.run(check())
