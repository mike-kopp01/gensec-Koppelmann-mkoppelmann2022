# Author: Michael Koppelmann
# Z-number: Z23649817
# Course: GenSec — Final Project (Siftfolio)

import pytest

from lib.scoring import score_risk


def test_scores_sources_with_capped_corroboration_and_local_sightings():
    result = score_risk({"virustotal": 85, "otx": 70, "abuseipdb": 40, "missing": None}, sightings=9)

    assert result == {
        "score": 100,
        "rated": True,
        "sources": {
            "virustotal": {"signal": 85, "points": 85},
            "otx": {"signal": 70, "points": 7},
            "abuseipdb": {"signal": 40, "points": 3},
            "missing": {"signal": None, "points": 0},
        },
        "local_sighting_points": 5,
    }


def test_missing_and_available_zero_evidence_remain_distinct():
    missing = score_risk({"virustotal": None}, sightings=6)
    zero = score_risk({"virustotal": 0}, sightings=6)

    assert missing["rated"] is False
    assert zero["rated"] is True
    assert missing["score"] == zero["score"] == 0
    assert missing["local_sighting_points"] == zero["local_sighting_points"] == 0


def test_ties_have_deterministic_attribution_and_sightings_are_bounded():
    result = score_risk({"zeta": 50, "alpha": 50}, sightings=100)
    assert result["sources"]["alpha"]["points"] == 50
    assert result["sources"]["zeta"]["points"] == 5
    assert result["local_sighting_points"] == 10
    assert result["score"] == 65


@pytest.mark.parametrize("signal", [-1, 101, 2.5, True])
def test_invalid_signals_are_rejected(signal):
    with pytest.raises(ValueError, match="integer from 0 to 100"):
        score_risk({"virustotal": signal})


def test_invalid_sightings_are_rejected():
    with pytest.raises(ValueError, match="nonnegative"):
        score_risk({}, sightings=-1)
