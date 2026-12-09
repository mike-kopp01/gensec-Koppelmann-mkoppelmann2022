# Author: Michael Koppelmann
# Z-number: Z23649817
# Course: GenSec — Final Project (Siftfolio)

"""Passive IOC enrichment over MCP stdio.

From the final directory:
    uv run --locked python -m servers.threatintel_server --mock
Remove --mock to use providers and keys from final/.env.
"""

import argparse
import asyncio
import base64
import hashlib
import json
import logging
import re
import sqlite3
from collections.abc import Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

import httpx
from fastmcp import FastMCP
from pydantic import SecretStr

from lib.cache import TTLCache
from lib.config import ENV_FILE, load_api_keys
from lib.http import API_URLS, ThreatIntelHTTP
from lib.iocs import IOC, defang, parse_indicator
from lib.redaction import redact_secrets


_FIXTURES = Path(__file__).with_name("fixtures") / "threatintel.json"
_CACHE = ENV_FILE.parent / "reports" / "threatintel.sqlite3"
_PUBLIC_TYPES = {"ip", "domain", "url", "hash"}
_PRIVATE_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home.arpa")
_USER_AGENT = "Siftfolio-Defensive-Triage/1.0"
_Result = dict[str, Any]


@dataclass(frozen=True)
class Provider:
    key: str | None = None
    header: str | None = None
    required: bool = False


_PROVIDERS = {
    "virustotal": Provider("VIRUSTOTAL_API_KEY", "x-apikey", required=True),
    "abuseipdb": Provider("ABUSEIPDB_API_KEY", "Key", required=True),
    "greynoise": Provider("GREYNOISE_API_KEY", "key"),
    "otx": Provider("OTX_API_KEY", "X-OTX-API-KEY", required=True),
    "shodan": Provider("SHODAN_API_KEY", required=True),
    "urlscan": Provider("URLSCAN_API_KEY", "API-Key"),
    "hibp_account": Provider("HIBP_API_KEY", "hibp-api-key", required=True),
    "hibp_password": Provider(),
    "crtsh": Provider(),
}


def _public_indicator(value: str) -> IOC | None:
    ioc = parse_indicator(value) if len(value) <= 2048 and value.strip().isprintable() else None
    if ioc is None or ioc.kind not in _PUBLIC_TYPES:
        return None
    if ioc.kind == "domain" and ioc.value.endswith(_PRIVATE_SUFFIXES):
        return None
    if ioc.kind == "url":
        url = urlsplit(ioc.value)
        decoded = unquote(ioc.value)
        if (
            (url.hostname or "").endswith(_PRIVATE_SUFFIXES)
            or "@" in unquote(url.path + "?" + url.query)
            or decoded != redact_secrets(decoded)
        ):
            return None
        return IOC("url", url._replace(fragment="").geturl())
    return ioc


def _pick(data: dict[str, Any], *keys: str) -> dict[str, Any]:
    return {key: data[key] for key in keys if key in data}


def _vt_summary(data: dict[str, Any]) -> dict[str, Any]:
    return _pick(
        data["data"]["attributes"], "last_analysis_stats", "reputation", "last_analysis_date"
    )


def _abuse_summary(data: dict[str, Any]) -> dict[str, Any]:
    return _pick(
        data["data"], "abuseConfidenceScore", "totalReports", "numDistinctUsers", "lastReportedAt"
    )


def _otx_summary(data: dict[str, Any]) -> dict[str, Any]:
    pulse_info = data["pulse_info"]
    return {
        "pulse_count": pulse_info["count"],
        "pulses": [
            _pick(pulse, "id", "name", "modified")
            for pulse in pulse_info.get("pulses", [])[:5]
        ],
    }


def _urlscan_summary(data: dict[str, Any]) -> dict[str, Any]:
    scans = data["results"]
    return {
        "matches": [
            _pick(item["task"], "uuid", "time") | _pick(item["page"], "domain", "status")
            for item in scans[:5]
        ],
    }


def _certificate_summary(data: list[dict[str, Any]]) -> dict[str, Any]:
    records = {row["id"]: row for row in data}
    latest = sorted(records.values(), key=lambda row: row.get("entry_timestamp", ""), reverse=True)
    return {
        "certificate_count": len(records),
        "recent_certificates": [
            _pick(row, "id", "issuer_name", "not_before", "not_after") for row in latest[:5]
        ],
    }


def _breach_summary(data: list[dict[str, Any]]) -> dict[str, Any]:
    return {"breaches": [row["Name"] for row in data]}


def _redact_provider_data(value: Any, secrets: tuple[str, ...]) -> Any:
    if isinstance(value, str):
        return redact_secrets(value, secrets)[:1000]
    if isinstance(value, list):
        return [_redact_provider_data(item, secrets) for item in value]
    if isinstance(value, dict):
        return {key: _redact_provider_data(item, secrets) for key, item in value.items()}
    return value


def _fixture_transport() -> httpx.MockTransport:
    fixtures = json.loads(_FIXTURES.read_text(encoding="utf-8"))
    hosts = {urlsplit(url).hostname: source for source, url in API_URLS.items()}

    def handle(request: httpx.Request) -> httpx.Response:
        source = hosts[request.url.host]
        if source == "hibp_password":
            prefix = request.url.path.rsplit("/", 1)[-1]
            return httpx.Response(200, text=fixtures[source].get(prefix, "0" * 35 + ":0"))
        sample = fixtures[source]
        if source == "virustotal":
            sample = sample[request.url.path.split("/")[-2]]
        return httpx.Response(sample["status_code"], json=sample.get("body"))

    return httpx.MockTransport(handle)


class ThreatIntel:
    """Keep a single shared throttle and TTL cache for the entire MCP process."""

    def __init__(self, mock: bool, http: ThreatIntelHTTP, cache: TTLCache | None) -> None:
        self.mock = mock
        self.http = http
        self.cache = cache
        self.keys = {} if mock else load_api_keys()
        self.secrets = tuple(self.keys.values())

    def result(self, source: str, status: str, **payload: Any) -> _Result:
        return {"source": source, "status": status, "mock": self.mock, **payload}

    def invalid(self, source: str, expected: str) -> _Result:
        return self.result(source, "invalid_input", message=f"Provide {expected}.")

    def request(
        self,
        source: str,
        endpoint: str,
        *,
        path_values: tuple[str, ...] = (),
        params: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
    ) -> httpx.Response | _Result:
        provider = _PROVIDERS[source]
        key = self.keys.get(provider.key) if provider.key else None
        if provider.required and not key and not self.mock:
            label = "HIBP key (HIBP_API_KEY)" if source == "hibp_account" else provider.key
            return self.result(source, "missing_key", message=f"This lookup requires {label} in final/.env.")

        request_headers = {"User-Agent": _USER_AGENT} | (headers or {})
        query = dict(params or {})
        if key and provider.header:
            request_headers[provider.header] = key
        if key and source == "shodan":
            query["key"] = key

        try:
            return self.http.get(
                source, endpoint, path_values=path_values, params=query, headers=request_headers
            )
        except httpx.HTTPStatusError as exc:
            code = exc.response.status_code
            status = {
                401: "unauthorized", 403: "forbidden", 404: "not_found", 429: "rate_limited",
            }.get(code, "provider_error")
            return self.result(source, status, http_status=code)
        except httpx.TimeoutException:
            return self.result(source, "timeout")
        except (httpx.RequestError, ValueError):
            return self.result(source, "provider_error")

    def lookup(
        self,
        source: str,
        target: str,
        endpoint: str,
        summarize: Callable[[Any], dict[str, Any]],
        *,
        path_values: tuple[str, ...] = (),
        params: dict[str, str] | None = None,
        cacheable: bool = True,
    ) -> _Result:
        cache = self.cache if cacheable else None
        cache_key = hashlib.sha256(target.encode("utf-8")).hexdigest()
        if cache:
            try:
                cached = cache.get(source, cache_key)
                if cached is not None:
                    return self.result(source, "ok", data=cached, cached=True)
            except (OSError, ValueError, sqlite3.Error):
                pass

        response = self.request(source, endpoint, path_values=path_values, params=params)
        if isinstance(response, dict):
            return response
        try:
            data = _redact_provider_data(summarize(response.json()), self.secrets)
        except (ValueError, KeyError, TypeError, AttributeError):
            return self.result(source, "provider_error", message="Unexpected provider response.")

        if cache:
            try:
                cache.set(source, cache_key, data)
            except (OSError, ValueError, sqlite3.Error):
                pass
        return self.result(source, "ok", data=data, cached=False)

    def vt_lookup(self, indicator: str) -> _Result:
        """Get an existing VirusTotal v3 report for a public IP, domain, URL or hash."""
        ioc = _public_indicator(indicator)
        if ioc is None:
            return self.invalid("virustotal", "one public IP, domain, URL or file hash")
        collection = {"ip": "ip_addresses", "domain": "domains", "url": "urls", "hash": "files"}
        identifier = ioc.value
        if ioc.kind == "url":
            identifier = base64.urlsafe_b64encode(identifier.encode("utf-8")).decode().rstrip("=")
        return self.lookup(
            "virustotal", ioc.value, collection[ioc.kind] + "/{}", _vt_summary,
            path_values=(identifier,),
        )

    def abuseipdb_check(self, ip: str) -> _Result:
        """Check AbuseIPDB confidence and report counts for one public IP."""
        ioc = _public_indicator(ip)
        if ioc is None or ioc.kind != "ip":
            return self.invalid("abuseipdb", "one public IP")
        return self.lookup(
            "abuseipdb", ioc.value, "check", _abuse_summary,
            params={"ipAddress": ioc.value, "maxAgeInDays": "90"},
        )

    def greynoise_lookup(self, ip: str) -> _Result:
        """Check GreyNoise Community classifications for one public IPv4 address."""
        ioc = _public_indicator(ip)
        if ioc is None or ioc.kind != "ip" or ":" in ioc.value:
            return self.invalid("greynoise", "one public IPv4 address")
        return self.lookup(
            "greynoise", ioc.value, "community/{}",
            lambda data: _pick(data, "noise", "riot", "classification", "name", "last_seen"),
            path_values=(ioc.value,),
        )

    def otx_lookup(self, indicator: str) -> _Result:
        """Get AlienVault OTX pulse context for a public IP, domain, URL or hash."""
        ioc = _public_indicator(indicator)
        if ioc is None:
            return self.invalid("otx", "one public IP, domain, URL or file hash")
        otx_type = {"ip": "IPv6" if ":" in ioc.value else "IPv4",
                    "domain": "domain", "url": "url", "hash": "file"}[ioc.kind]
        return self.lookup(
            "otx", ioc.value, f"indicators/{otx_type}/{{}}/general", _otx_summary,
            path_values=(ioc.value,),
        )

    def shodan_host(self, ip: str) -> _Result:
        """Get passive network ownership and last-observed metadata for one public IP."""
        ioc = _public_indicator(ip)
        if ioc is None or ioc.kind != "ip":
            return self.invalid("shodan", "one public IP")
        return self.lookup(
            "shodan", ioc.value, "shodan/host/{}",
            lambda data: _pick(data, "org", "isp", "asn", "country_code", "last_update"),
            path_values=(ioc.value,), params={"minify": "true"},
        )

    def urlscan_search(self, indicator: str) -> _Result:
        """Search existing urlscan records by public IP, domain, URL or SHA-256."""
        ioc = _public_indicator(indicator)
        if ioc is None or (ioc.kind == "hash" and len(ioc.value) != 64):
            return self.invalid("urlscan", "one public IP, domain, URL or SHA-256 hash")
        field = {"ip": "ip", "domain": "page.domain.keyword",
                 "url": "task.url.keyword", "hash": "hash"}[ioc.kind]
        escaped = ioc.value.replace("\\", "\\\\").replace('"', '\\"')
        return self.lookup(
            "urlscan", ioc.value, "search/", _urlscan_summary,
            params={"q": f'{field}:"{escaped}" AND task.visibility:public', "size": "5"},
        )

    def crtsh_lookup(self, domain: str) -> _Result:
        """Get a certificate transparency summary for one exact public domain."""
        ioc = _public_indicator(domain)
        if ioc is None or ioc.kind != "domain":
            return self.invalid("crtsh", "one public domain")
        return self.lookup(
            "crtsh", ioc.value, "", _certificate_summary,
            params={"q": ioc.value, "output": "json"},
        )

    def hibp_pwned_password(self, password: SecretStr) -> _Result:
        """Check an example or user-supplied password locally using the HIBP range API."""
        source = "hibp_password"
        plaintext = password.get_secret_value()
        if not plaintext or len(plaintext) > 4096:
            return self.invalid(source, "a password of 1 to 4096 characters")
        try:
            digest = hashlib.sha1(plaintext.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
        except UnicodeError:
            return self.invalid(source, "a UTF-8 encodable password")
        prefix, suffix = digest[:5], digest[5:]
        response = self.request(source, "range/{}", path_values=(prefix,), headers={"Add-Padding": "true"})
        if isinstance(response, dict):
            return response

        count = 0
        lines = response.text.splitlines()
        if not lines or any(not re.fullmatch(r"[0-9A-Fa-f]{35}:[0-9]{1,16}", line) for line in lines):
            return self.result(source, "provider_error", message="Unexpected HIBP range response.")
        for line in lines:
            candidate, _, total = line.partition(":")
            if candidate.upper() == suffix:
                count = int(total)
                break
        return self.result(source, "ok", data={"pwned": count > 0, "count": count})

    def hibp_breached_account(self, email: str) -> _Result:
        """Check a user-authorized email against HIBP's public breach records."""
        source = "hibp_account"
        ioc = parse_indicator(email) if len(email) <= 254 else None
        if ioc is None or ioc.kind != "email":
            return self.invalid(source, "one email address")
        return self.lookup(
            source, ioc.value, "breachedaccount/{}", _breach_summary,
            path_values=(ioc.value,), params={"truncateResponse": "true"}, cacheable=False,
        )

    async def enrich_indicator(self, indicator: str, include_account_breaches: bool = False) -> _Result:
        """Detect an IOC and query applicable sources concurrently. Email breach checks are opt-in."""
        ioc = parse_indicator(indicator) if len(indicator) <= 2048 else None
        if ioc is None:
            return self.invalid("enrichment", "one public IP, domain, URL, file hash or email")
        if ioc.kind == "email":
            target = _public_indicator(ioc.value.rsplit("@", 1)[1])
        else:
            target = _public_indicator(ioc.value)
        if target is None:
            return self.invalid("enrichment", "one public, non-sensitive indicator")

        lookups = [(self.vt_lookup, target.value), (self.otx_lookup, target.value)]
        if target.kind == "ip":
            lookups.extend([(self.abuseipdb_check, target.value), (self.shodan_host, target.value)])
            if ":" not in target.value:
                lookups.append((self.greynoise_lookup, target.value))
        if target.kind == "domain":
            lookups.append((self.crtsh_lookup, target.value))
        if target.kind != "hash" or len(target.value) == 64:
            lookups.append((self.urlscan_search, target.value))
        if ioc.kind == "email" and include_account_breaches:
            lookups.append((self.hibp_breached_account, ioc.value))

        results = await asyncio.gather(*(asyncio.to_thread(tool, value) for tool, value in lookups))
        return self.result(
            "enrichment", "ok", kind=ioc.kind, lookup_value=defang(target.value),
            results={item["source"]: item for item in results},
        )


def create_server(*, mock: bool = False) -> FastMCP:
    """Build a stdio server with either live providers or isolated offline fixtures."""
    options = {"retries": 1, "max_backoff": 20.0}
    if mock:
        options["transport"] = _fixture_transport()
        options["requests_per_minute"] = dict.fromkeys(API_URLS, 600_000)
    http = ThreatIntelHTTP(**options)
    cache = None
    if not mock:
        try:
            cache = TTLCache(_CACHE)
        except (OSError, sqlite3.Error):
            pass

    intel = ThreatIntel(mock, http, cache)

    @asynccontextmanager
    async def lifespan(_server):
        try:
            yield
        finally:
            http.close()

    server = FastMCP("Siftfolio Threat Intelligence", lifespan=lifespan)
    for tool in (
        intel.vt_lookup, intel.abuseipdb_check, intel.greynoise_lookup, intel.otx_lookup,
        intel.shodan_host, intel.urlscan_search, intel.hibp_pwned_password,
        intel.hibp_breached_account, intel.crtsh_lookup, intel.enrich_indicator,
    ):
        server.tool(tool)
    return server


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--mock", action="store_true", help="Use offline fixtures; never contact providers.")
    args = parser.parse_args()

    # Keep third-party debug logging away from tool arguments and URLs carrying keys.
    logging.disable(logging.CRITICAL)
    create_server(mock=args.mock).run(transport="stdio", show_banner=False)


if __name__ == "__main__":
    main()
