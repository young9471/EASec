from __future__ import annotations

import pytest

from easec.models import SafetyLevel, Scope
from easec.safety import SafetyViolation, ScopeGuard, redact


def test_scope_allows_explicit_host():
    guard = ScopeGuard(Scope(allowed_hosts=["127.0.0.1"]))
    assert guard.require_host("127.0.0.1") == "127.0.0.1"


def test_scope_rejects_unlisted_host():
    guard = ScopeGuard(Scope(allowed_hosts=["127.0.0.1"]))
    with pytest.raises(SafetyViolation):
        guard.require_host("10.255.255.1")


def test_scope_rejects_public_target_by_default():
    guard = ScopeGuard(Scope(allowed_hosts=["8.8.8.8"]))
    with pytest.raises(SafetyViolation):
        guard.require_live("8.8.8.8")


def test_intrusive_check_blocked_without_flag():
    from easec.models import CheckSpec

    guard = ScopeGuard(Scope(allowed_hosts=["127.0.0.1"], allow_intrusive=False))
    check = CheckSpec(id="X-1", title="x", adapter="http", safety=SafetyLevel.INTRUSIVE)
    with pytest.raises(SafetyViolation):
        guard.require_check(check, SafetyLevel.INTRUSIVE)


def test_redact_json_token():
    text = '{"cloud_token": "mock-telemetry-token-0123456789"}'
    masked = redact(text)
    assert "mock-telemetry-token" not in masked
    assert "***" in masked