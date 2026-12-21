"""Verify the readiness fixture validates the real ReadinessResponse contract."""

from __future__ import annotations

import json

import pytest

from sentinel_v4.persistence import SCHEMA_VERSION

from harness import (
    HarnessError,
    parse_readiness_response,
    wait_for_readiness,
)


def test_live_readiness_reports_schema_8_and_valid_chain(e2e):
    model = e2e.readiness
    assert model is not None
    assert model.status == "ready"
    assert model.database_ready is True
    assert model.schema_version == SCHEMA_VERSION == 8
    assert model.audit_chain_valid is True
    assert model.audit_events_count >= 2  # two provisioned accounts are audited

    # Polling again after startup must remain consistently ready. The audit
    # event count can grow as earlier browser tests add events, so only the
    # invariant fields must be stable.
    again = wait_for_readiness(timeout=10.0)
    assert again.status == model.status
    assert again.database_ready == model.database_ready
    assert again.schema_version == model.schema_version
    assert again.audit_chain_valid == model.audit_chain_valid
    assert again.audit_events_count >= model.audit_events_count


def test_readiness_parser_rejects_malformed_json():
    with pytest.raises(HarnessError):
        parse_readiness_response(200, "{not-json")


def test_readiness_parser_rejects_wrong_schema_version_type():
    body = json.dumps(
        {
            "status": "ready",
            "database_ready": True,
            "schema_version": "1.0",
            "audit_chain_valid": True,
            "audit_events_count": 0,
        }
    )
    with pytest.raises(HarnessError):
        parse_readiness_response(200, body)


def test_readiness_parser_rejects_missing_fields():
    body = json.dumps({"status": "ready"})
    with pytest.raises(HarnessError):
        parse_readiness_response(200, body)


def test_readiness_parser_accepts_503_not_ready():
    body = json.dumps(
        {
            "status": "not_ready",
            "database_ready": False,
            "schema_version": None,
            "audit_chain_valid": False,
            "audit_events_count": 0,
            "detail": "Database readiness check failed",
        }
    )
    model = parse_readiness_response(503, body)
    assert model.status == "not_ready"
    assert model.database_ready is False


def test_readiness_parser_rejects_unexpected_status():
    with pytest.raises(HarnessError):
        parse_readiness_response(500, "{}")


def test_readiness_poll_times_out_on_connection_refusal():
    with pytest.raises(HarnessError):
        wait_for_readiness(host="127.0.0.1", port=1, timeout=1.0, interval=0.1)
