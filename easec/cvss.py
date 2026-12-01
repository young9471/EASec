"""Minimal CVSS v3.1 base-score calculator (no external dependency).

Only the base metrics are supported, which is what EASec stores on findings.
Vectors look like: AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
"""

from __future__ import annotations

from typing import Dict, Optional, Tuple

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def _roundup(value: float) -> float:
    """CVSS 3.1 Appendix A roundup."""
    import math

    int_input = round(value * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def parse_vector(vector: str) -> Dict[str, str]:
    metrics: Dict[str, str] = {}
    for part in vector.strip().split("/"):
        if ":" not in part:
            continue
        key, value = part.split(":", 1)
        metrics[key.strip().upper()] = value.strip().upper()
    return metrics


def score_vector(vector: str) -> Optional[float]:
    try:
        m = parse_vector(vector)
        scope_changed = m.get("S", "U") == "C"
        av = _AV[m["AV"]]
        ac = _AC[m["AC"]]
        pr = (_PR_CHANGED if scope_changed else _PR_UNCHANGED)[m["PR"]]
        ui = _UI[m["UI"]]
        c = _CIA[m["C"]]
        i = _CIA[m["I"]]
        a = _CIA[m["A"]]
    except KeyError:
        return None

    iss = 1 - ((1 - c) * (1 - i) * (1 - a))
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    else:
        impact = 6.42 * iss
    exploitability = 8.22 * av * ac * pr * ui

    if impact <= 0:
        return 0.0
    if scope_changed:
        base = _roundup(min(1.08 * (impact + exploitability), 10))
    else:
        base = _roundup(min(impact + exploitability, 10))
    return base


def severity_for_score(score: Optional[float]) -> str:
    if score is None:
        return "info"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def score_and_severity(vector: str) -> Tuple[Optional[float], str]:
    score = score_vector(vector)
    return score, severity_for_score(score)