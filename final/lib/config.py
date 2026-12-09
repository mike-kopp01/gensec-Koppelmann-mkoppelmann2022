# Author: Michael Koppelmann
# Z-number: Z23649817
# Course: GenSec — Final Project (Siftfolio)

"""Read project credentials from a local dotenv file."""

from pathlib import Path

from dotenv import dotenv_values


ENV_FILE = Path(__file__).resolve().parents[1] / ".env"
KEY_NAMES = (
    "GOOGLE_API_KEY",
    "VIRUSTOTAL_API_KEY",
    "ABUSEIPDB_API_KEY",
    "GREYNOISE_API_KEY",
    "OTX_API_KEY",
    "SHODAN_API_KEY",
    "URLSCAN_API_KEY",
    "HIBP_API_KEY",
)


def load_api_keys(path: str | Path = ENV_FILE) -> dict[str, str]:
    """Return nonempty keys from the specified file without environment fallback."""
    values = dotenv_values(path, interpolate=False, encoding="utf-8-sig")
    return {name: value for name in KEY_NAMES if (value := values.get(name))}
