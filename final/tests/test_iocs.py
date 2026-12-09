# Author: Michael Koppelmann
# Z-number: Z23649817
# Course: GenSec — Final Project (Siftfolio)

import pytest

from lib.iocs import IOC, defang, extract_iocs, parse_indicator, refang


def test_extracts_normalizes_and_deduplicates_all_indicator_types():
    md5 = "ABCDEF12" * 4
    sha1 = "ABCDEF12" * 5
    sha256 = "ABCDEF12" * 8
    text = (
        f"8[.]8[.]8[.]8 8.8.8.8:53 [2606:4700:4700::1111]:443 "
        f"User[@]EXAMPLE[.]NET User@example.net EXAMPLE.NET example.net "
        f"(hxxps[:]//EXAMPLE[.]NET:443/login), https://example.net/login "
        f"{md5} {md5.lower()} {sha1} {sha256}"
    )

    assert extract_iocs(text) == [
        IOC("ip", "8.8.8.8"),
        IOC("ip", "2606:4700:4700::1111"),
        IOC("email", "User@example.net"),
        IOC("domain", "example.net"),
        IOC("url", "https://example.net/login"),
        IOC("hash", md5.lower()),
        IOC("hash", sha1.lower()),
        IOC("hash", sha256.lower()),
    ]


def test_filters_non_public_ips_including_ipv4_mapped_ipv6_and_url_hosts():
    text = (
        "0.0.0.0 10.1.2.3 100.64.0.1 127.0.0.1 169.254.4.5 192.168.4.5 "
        "224.0.0.1 ::1 fe80::1 ::ffff:192.168.1.1 "
        "http://127.0.0.1/admin https://[fc00::1]/admin 8.8.4.4"
    )
    assert extract_iocs(text) == [IOC("ip", "8.8.4.4")]


@pytest.mark.parametrize(
    "indicator",
    ["https://example.net/a?b=1", "User@example.net", "8.8.8.8", "2606:4700:4700::1111"],
)
def test_defang_round_trip(indicator):
    safe = defang(indicator)
    assert safe != indicator
    assert refang(safe) == indicator
    assert parse_indicator(safe) == parse_indicator(indicator)


def test_parse_indicator_rejects_partial_input():
    assert parse_indicator("investigate 8.8.8.8") is None
    assert parse_indicator("127.0.0.1") is None
