# Author: Michael Koppelmann
# Z-number: Z23649817
# Course: GenSec — Final Project (Siftfolio)

"""Bounded GET requests to the configured threat-intelligence APIs."""

import math
import re
import time
from collections.abc import Mapping
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from threading import Lock
from urllib.parse import quote

import httpx


API_URLS = {
    "virustotal": "https://www.virustotal.com/api/v3/",
    "abuseipdb": "https://api.abuseipdb.com/api/v2/",
    "greynoise": "https://api.greynoise.io/v3/",
    "otx": "https://otx.alienvault.com/api/v1/",
    "shodan": "https://api.shodan.io/",
    "urlscan": "https://urlscan.io/api/v1/",
    "hibp_account": "https://haveibeenpwned.com/api/v3/",
    "hibp_password": "https://api.pwnedpasswords.com/",
    "crtsh": "https://crt.sh/",
}
DEFAULT_REQUESTS_PER_MINUTE = {
    "virustotal": 4,
    "abuseipdb": 15,
    "greynoise": 6,
    "otx": 15,
    "shodan": 30,
    "urlscan": 6,
    "hibp_account": 10,
    "hibp_password": 30,
    "crtsh": 6,
}
_ENDPOINT = re.compile(r"[a-zA-Z0-9._:-]+(?:/[a-zA-Z0-9._:-]+)*/?")


class ThreatIntelHTTP:
    """Reuse one instance so all callers share the per-provider request limits."""

    def __init__(
        self,
        *,
        requests_per_minute: Mapping[str, float] | None = None,
        timeout: float = 10.0,
        retries: int = 3,
        max_backoff: float = 60.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        limits = DEFAULT_REQUESTS_PER_MINUTE | dict(requests_per_minute or {})
        if limits.keys() != API_URLS.keys() or any(
            not math.isfinite(rate) or rate <= 0 for rate in limits.values()
        ):
            raise ValueError("Rate limits must be positive and use known API names")
        if retries < 0 or any(
            not math.isfinite(value) or value <= 0 for value in (timeout, max_backoff)
        ):
            raise ValueError("Use a nonnegative retry count and positive timeout and backoff")

        self._intervals = {api: 60.0 / rate for api, rate in limits.items()}
        self._next_request = dict.fromkeys(API_URLS, 0.0)
        self._locks = {api: Lock() for api in API_URLS}
        self._retries = retries
        self._max_backoff = max_backoff
        self._client = httpx.Client(
            timeout=httpx.Timeout(timeout),
            follow_redirects=False,
            trust_env=False,
            transport=transport,
        )

    def __enter__(self) -> "ThreatIntelHTTP":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def close(self) -> None:
        self._client.close()

    def get(
        self,
        api: str,
        endpoint: str,
        *,
        path_values: tuple[str, ...] = (),
        params: Mapping[str, str] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> httpx.Response:
        """Return a successful response or raise the final HTTP or transport error."""
        base = API_URLS.get(api)
        template = endpoint.replace("{}", "value")
        if (
            base is None
            or (template and not _ENDPOINT.fullmatch(template))
            or any(segment in {".", ".."} for segment in template.split("/"))
            or endpoint.count("{}") != len(path_values)
            or any(value in {"", ".", ".."} for value in path_values)
        ):
            raise ValueError("Use a known API and a relative endpoint path")
        path = endpoint.format(*(quote(value, safe="") for value in path_values))

        for attempt in range(self._retries + 1):
            with self._locks[api]:
                delay = self._next_request[api] - time.monotonic()
                if delay > max(self._max_backoff, self._intervals[api]):
                    raise httpx.TimeoutException(f"{api} is still in a Retry-After cooldown")
                if delay > 0:
                    time.sleep(delay)
                self._next_request[api] = time.monotonic() + self._intervals[api]
                response = self._client.get(base + path, params=params, headers=headers)
                retryable = response.status_code == 429 or 500 <= response.status_code <= 599
                if not retryable:
                    return response.raise_for_status()

                retry_after = _retry_after_seconds(response.headers.get("Retry-After"))
                if retry_after is not None:
                    self._next_request[api] = max(
                        self._next_request[api], time.monotonic() + retry_after
                    )
                if attempt == self._retries or (
                    retry_after is not None and retry_after > self._max_backoff
                ):
                    return response.raise_for_status()

                backoff = min(self._max_backoff, 2.0 ** min(attempt, 1023))
                self._next_request[api] = max(
                    self._next_request[api], time.monotonic() + backoff
                )

        raise AssertionError("Request loop must return or raise")


def _retry_after_seconds(header: str | None) -> float | None:
    if not header:
        return None
    if header.isascii() and header.isdecimal():
        return float(header)
    try:
        date = parsedate_to_datetime(header)
        return max(0.0, (date - datetime.now(timezone.utc)).total_seconds())
    except (TypeError, ValueError, OverflowError):
        return None
