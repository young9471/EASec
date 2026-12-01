from __future__ import annotations

from easec.cvss import score_vector, severity_for_score


def test_critical_vector_scores_98():
    assert score_vector("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8


def test_medium_vector():
    score = score_vector("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N")
    assert score == 5.3
    assert severity_for_score(score) == "medium"


def test_invalid_vector_returns_none():
    assert score_vector("not-a-vector") is None


def test_severity_mapping():
    assert severity_for_score(9.8) == "critical"
    assert severity_for_score(7.5) == "high"
    assert severity_for_score(4.0) == "medium"
    assert severity_for_score(0.1) == "low"