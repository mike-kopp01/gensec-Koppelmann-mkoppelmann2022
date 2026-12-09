# Author: Michael Koppelmann
# Z-number: Z23649817
# Course: GenSec — Final Project (Siftfolio)

"""Prevent the test suite from making real HTTP requests."""

from pathlib import Path

import httpx
import pytest


@pytest.fixture(autouse=True)
def block_live_http(monkeypatch):
    def fail_sync(self, request):
        pytest.fail(f"Unexpected live HTTP request to {request.url.host}")

    async def fail_async(self, request):
        pytest.fail(f"Unexpected live HTTP request to {request.url.host}")

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", fail_sync)
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", fail_async)


@pytest.fixture
def samples():
    return Path(__file__).resolve().parents[1] / "samples"
