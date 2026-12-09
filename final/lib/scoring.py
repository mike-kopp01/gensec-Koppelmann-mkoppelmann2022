# Author: Michael Koppelmann
# Z-number: Z23649817
# Course: GenSec — Final Project (Siftfolio)

"""Deterministic indicator priority scoring with source attribution."""

from collections.abc import Mapping
from typing import TypedDict


class SourceBreakdown(TypedDict):
    signal: int | None
    points: int


class RiskScore(TypedDict):
    score: int
    rated: bool
    sources: dict[str, SourceBreakdown]
    local_sighting_points: int


def score_risk(signals: Mapping[str, int | None], *, sightings: int = 0) -> RiskScore:
    """Score normalized 0–100 provider signals. Use None for unavailable evidence.

    The strongest source supplies the base. Each other positive source adds one
    tenth of its signal, sharing a 10-point corroboration budget. Local sightings
    add up to 10 points when a provider has a positive finding. Contributions
    stop at 100, and an all-missing result carries rated=False.
    """
    if type(sightings) is not int or sightings < 0:
        raise ValueError("Sightings must be a nonnegative integer")

    sources: dict[str, SourceBreakdown] = {}
    available: list[tuple[str, int]] = []
    for source, signal in signals.items():
        if signal is not None:
            if type(signal) is not int or not 0 <= signal <= 100:
                raise ValueError(f"Signal for {source} must be an integer from 0 to 100")
            available.append((source, signal))
        sources[source] = {"signal": signal, "points": 0}

    score = 0
    local_points = 0
    if available:
        available.sort(key=lambda pair: (-pair[1], pair[0]))
        strongest, score = available[0]
        sources[strongest]["points"] = score
        bonus_left = 10
        for source, signal in available[1:]:
            points = min(signal // 10, bonus_left, 100 - score)
            sources[source]["points"] = points
            score += points
            bonus_left -= points
        if score > 0:
            local_points = min(sightings, 10, 100 - score)
            score += local_points

    return {
        "score": score,
        "rated": bool(available),
        "sources": sources,
        "local_sighting_points": local_points,
    }
