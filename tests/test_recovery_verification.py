
import json

import pytest

from backend.app.recovery.verification import assess_recovery_readiness

@pytest.fixture
def test_asset():
    return {
        "id": 1,
        "asset_name": "Test Domain Controller",
        "asset_type": "Active Directory",
        "hostname": "TEST-DC01",
        "operating_system": "Windows Server 2022",
        "environment": "testing",
    }

def make_evidence(
    evidence_data,
    status="success",
    collection_type="simulated",
    collected_at="2026-11-29T12:00:00+00:00",
    evidence_id=1,
):
    return {
        "id": evidence_id,
        "asset_id": 1,
        "collector": "windows_server",
        "collection_type": collection_type,
        "status": status,
        "collected_at": collected_at,
        "evidence_data": json.dumps(evidence_data),
    }

def test_assessment_without_evidence_reports_insufficient_evidence(
    test_asset,
):
    result = assess_recovery_readiness(test_asset, [])

    assert result["confidence"] == 0
    assert result["recovery_verified"] is False
    assert result["evidence_summary"]["records_received"] == 0
    assert result["assessment_status"] == "insufficient_evidence"

def test_dns_running_does_not_prove_active_directory_recovery(
    test_asset,
):
    evidence = make_evidence({
        "services": [
            {"name": "DNS", "status": "running"},
        ],
    })

    result = assess_recovery_readiness(test_asset, [evidence])

    assert result["recovery_verified"] is False
    assert result["dependency_analysis"][0]["status"] == "not_assessed"
    assert isinstance(result["confidence"], int)
    assert 0 <= result["confidence"] <= 100

def test_stopped_dns_identifies_active_directory_dependency_risk(
    test_asset,
):
    evidence = make_evidence({
        "services": [
            {"name": "Active Directory", "status": "running"},
            {"name": "DNS", "status": "stopped"},
        ],
    })

    result = assess_recovery_readiness(test_asset, [evidence])

    assert result["dependency_analysis"][0]["status"] == "risk_identified"
    assert any("DNS" in risk for risk in result["risks"])
    assert result["recovery_verified"] is False

def test_simulated_evidence_is_identified(test_asset):
    evidence = make_evidence({
        "services": [
            {"name": "DNS", "status": "running"},
        ],
    })

    result = assess_recovery_readiness(test_asset, [evidence])

    assert any(
        "simulated" in limitation.lower()
        for limitation in result["limitations"]
    )

def test_recovery_is_never_claimed_without_verified_test(test_asset):
    evidence = make_evidence({
        "services": [
            {"name": "DNS", "status": "running"},
            {"name": "DHCP", "status": "running"},
        ],
    })

    result = assess_recovery_readiness(test_asset, [evidence])

    assert result["recovery_verified"] is False

def test_stopped_service_is_reported(test_asset):
    evidence = make_evidence({
        "services": [
            {"name": "Windows Update", "status": "stopped"},
        ],
    })

    result = assess_recovery_readiness(test_asset, [evidence])

    assert result["service_health"][0]["status"] == "failure_observed"
    assert len(result["risks"]) >= 1

def test_invalid_evidence_json_is_handled_safely(test_asset):
    evidence = make_evidence({})
    evidence["evidence_data"] = "{invalid json"

    result = assess_recovery_readiness(test_asset, [evidence])

    assert isinstance(result, dict)
    assert result["recovery_verified"] is False

def test_failed_collection_is_reported(test_asset):
    evidence = make_evidence(
        {"services": []},
        status="failed",
    )

    result = assess_recovery_readiness(test_asset, [evidence])

    assert result["evidence_summary"]["failed_records"] == 1
    assert any(
        "did not report successful collection" in finding
        for finding in result["findings"]
    )

def test_evidence_freshness_is_not_assumed(test_asset):
    evidence = make_evidence({
        "services": [
            {"name": "DNS", "status": "running"},
        ],
    })

    result = assess_recovery_readiness(test_asset, [evidence])

    timestamp = result["evidence_summary"]["timestamps"][0]

    assert timestamp["valid"] is True
    assert timestamp["freshness"] == "not_evaluated"

def test_multiple_evidence_records_are_analysed(test_asset):
    first = make_evidence(
        {"services": [{"name": "DNS", "status": "running"}]},
        evidence_id=1,
    )

    second = make_evidence(
        {"services": [{"name": "DHCP", "status": "running"}]},
        evidence_id=2,
        collected_at="2026-11-29T13:00:00+00:00",
    )

    result = assess_recovery_readiness(test_asset, [first, second])

    assert result["evidence_summary"]["records_received"] == 2
    assert len(result["service_health"]) == 2
    assert result["recovery_verified"] is False