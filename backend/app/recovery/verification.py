
import json
from datetime import datetime, timezone

from backend.app.recovery.freshness import evaluate_evidence_freshness


def _decode_evidence_data(raw_data):
    """Decode stored evidence JSON without inventing missing information."""
    if isinstance(raw_data, dict):
        return raw_data

    if isinstance(raw_data, str):
        try:
            decoded = json.loads(raw_data)
            return decoded if isinstance(decoded, dict) else {}
        except (json.JSONDecodeError, TypeError):
            return {}

    return {}


def _normalise_status(value):
    """Normalise a service status for consistent rule evaluation."""
    if not isinstance(value, str):
        return "unknown"

    return value.strip().lower()


def _parse_timestamp(value):
    """Parse an ISO timestamp, returning None when it is invalid."""
    if not isinstance(value, str) or not value.strip():
        return None

    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))

        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)

        return parsed
    except ValueError:
        return None

def _build_recovery_gap_report(dependency_status):
    gaps = []

    if dependency_status == "missing_dns_evidence":
        gaps.append({
            "category": "dependency",
            "component": "DNS",
            "status": "missing_evidence",
            "severity": "unknown",
            "explanation": (
                "Active Directory evidence exists, but DNS evidence "
                "was not supplied for this assessment."
            ),
            "recommended_action": (
                "Collect authorised DNS service and domain-resolution "
                "evidence."
            ),
        })

    elif dependency_status == "not_assessed":
        gaps.append({
            "category": "dependency",
            "component": "Active Directory and DNS",
            "status": "not_assessed",
            "severity": "unknown",
            "explanation": (
                "Available evidence was insufficient to assess "
                "the Active Directory and DNS dependency."
            ),
            "recommended_action": (
                "Collect authorised Active Directory and DNS evidence."
            ),
        })

    gaps.append({
        "category": "backup",
        "component": "Backup evidence",
        "status": "not_assessed",
        "severity": "unknown",
        "explanation": (
            "Backup integrity and freshness have not been assessed "
            "using the evidence supplied."
        ),
        "recommended_action": (
            "Provide authorised backup integrity and freshness evidence."
        ),
    })

    gaps.append({
        "category": "recovery_test",
        "component": "Recovery rehearsal",
        "status": "not_verified",
        "severity": "unknown",
        "explanation": (
            "No completed and verified restoration result was supplied."
        ),
        "recommended_action": (
            "Arrange an authorised isolated recovery rehearsal."
        ),
    })

    return {
        "overall_status": "insufficient_evidence",
        "recovery_verified": False,
        "gaps": gaps,
        "approval_required": True,
    }

def assess_recovery_readiness(
    asset,
    evidence_records,
    max_age_days=None,
    reference_time=None,
):
    """
    Produce a deterministic, read-only recovery-readiness assessment.

    This function does not modify assets, evidence, services,
    configurations, or infrastructure.

    Evidence collection status and recovery verification are
    treated as separate concepts.
    """
    asset = dict(asset)
    records = [dict(record) for record in evidence_records]

    findings = []
    risks = []
    recommendations = []
    service_observations = {}

    if not records:
        return {
            "asset": {
                "id": asset.get("id"),
                "asset_name": asset.get("asset_name"),
                "hostname": asset.get("hostname"),
                "operating_system": asset.get("operating_system"),
                "environment": asset.get("environment"),
            },
            "assessment_status": "insufficient_evidence",
            "confidence": 0,
            "confidence_breakdown": {
                "metric": "evidence_collection_confidence",
                "calculation": (
                    "Successful evidence records / records received × 100"
                ),
                "collection_success": {
                    "status": "not_evaluated",
                    "score_percentage": 0,
                    "successful_records": 0,
                    "records_received": 0,
                },
                "source_provenance": {
                    "status": "not_verified",
                    "explanation": "No evidence was supplied.",
                },
                "service_coverage": {
                    "status": "not_evaluated",
                    "explanation": (
                        "No approved asset-role service baseline was supplied."
                    ),
                },
                "freshness": {
                    "status": "not_evaluated",
                    "explanation": "No evidence was supplied.",
                },
            },
            "evidence_summary": {
                "records_received": 0,
                "successful_records": 0,
                "failed_records": 0,
                "collection_types": [],
                "timestamps": [],
            },
            "service_health": [],
            "dependency_analysis": [
                {
                    "dependency": "Active Directory depends on DNS",
                    "status": "not_assessed",
                    "explanation": (
                        "No evidence was supplied to verify "
                        "the relevant services or dependency."
                    ),
                }
            ],
            "findings": [
                "No evidence records are available for this asset."
            ],
            "risks": [
                "Recovery readiness cannot be established without evidence."
            ],
            "recommendations": [
                "Collect authorised evidence from the relevant infrastructure systems.",
                "Obtain documented backup and recovery-test results.",
            ],

            "recovery_verified": False,
            "recovery_gap_report": _build_recovery_gap_report(
                "not_assessed"
            ),
            
            "limitations": [
                "No infrastructure evidence was available.",
                "No completed and verified recovery test was supplied.",
            ],
            "disclaimer": (
                "This assessment evaluates available evidence only. "
                "It does not prove successful disaster recovery."
            ),
        }

    successful_records = 0
    failed_records = 0
    collection_types = set()
    timestamps = []

    for record in records:
        record_status = _normalise_status(record.get("status"))

        if record_status == "success":
            successful_records += 1
        else:
            failed_records += 1

        collection_type = record.get("collection_type")

        if isinstance(collection_type, str):
            collection_types.add(collection_type)

        collected_at = record.get("collected_at")

        if collected_at:
            timestamps.append(collected_at)

        evidence_data = _decode_evidence_data(
            record.get("evidence_data")
        )

        services = evidence_data.get("services", [])

        if not isinstance(services, list):
            findings.append(
                "A record contains an invalid service evidence structure."
            )
            continue

        for service in services:
            if not isinstance(service, dict):
                continue

            name = service.get("name")

            if not isinstance(name, str) or not name.strip():
                continue

            normalised_name = name.strip().lower()
            status = _normalise_status(service.get("status"))

            service_observations.setdefault(
                normalised_name, []
            ).append({
                "name": name.strip(),
                "status": status,
                "evidence_id": record.get("id"),
                "collection_type": record.get("collection_type"),
                "collected_at": collected_at,
            })

    # Assess observed service health.
    # Observations do not prove recovery readiness.

    service_health = []

    for service_name, observations in sorted(
        service_observations.items()
    ):
        statuses = sorted({
            observation["status"]
            for observation in observations
        })

        if (
            "running" in statuses
            and ({"stopped", "failed"} & set(statuses))
        ):
            health_status = "contradiction_detected"

            findings.append(
                f"{service_name.upper()} has conflicting service "
                "status observations. Administrator investigation "
                "is required."
            )

            risks.append(
                f"{service_name.upper()} has conflicting evidence "
                "that prevents a reliable health assessment."
            )

            recommendations.append(
                f"Ask an authorised administrator to investigate "
                f"the conflicting {service_name.upper()} observations."
            )

        elif "stopped" in statuses or "failed" in statuses:
            health_status = "failure_observed"

            findings.append(
                f"{service_name.upper()} has evidence of a stopped "
                "or failed state. Its recovery impact requires "
                "administrator review."
            )

            risks.append(
                f"{service_name.upper()} has evidence of a stopped or failed state."
            )

            recommendations.append(
                f"Ask an authorised administrator to investigate "
                f"{service_name.upper()} and assess its recovery impact."
            )

        elif statuses == {"running"}:
            health_status = "running_observed"

        else:
            health_status = "inconclusive"

            findings.append(
                f"{service_name.upper()} has incomplete or inconclusive status evidence."
            )

        service_health.append({
            "service": observations[-1]["name"],
            "status": health_status,
            "observations": observations,
        })

    # Active Directory depends on DNS.
    # This is a known dependency rule, not proof that either service works.

    ad_observations = service_observations.get(
        "active directory", []
    )
    dns_observations = service_observations.get("dns", [])

    if ad_observations and dns_observations:
        dns_statuses = {
            item["status"] for item in dns_observations
        }

        if "stopped" in dns_statuses or "failed" in dns_statuses:
            dependency_status = "risk_identified"

            risks.append(
                "DNS has evidence of failure, creating a potential "
                "dependency risk for Active Directory."
            )

        elif dns_statuses == {"running"}:
            dependency_status = "dns_running_observed"

        else:
            dependency_status = "inconclusive"
        if (
            "running" in dns_statuses
            and ({"stopped", "failed"} & dns_statuses)
        ):
            dependency_status = "contradiction_detected"

            risks.append(
                "DNS has conflicting service status observations. "
                "The Active Directory dependency cannot be reliably assessed."
            )

            recommendations.append(
                "Ask an authorised administrator to reconcile "
                "the conflicting DNS evidence."
            )

        elif "stopped" in dns_statuses or "failed" in dns_statuses:
            dependency_status = "risk_identified"

            risks.append(
                "DNS has evidence of failure, creating a potential "
                "dependency risk for Active Directory."
            )

        elif dns_statuses == {"running"}:
            dependency_status = "dns_running_observed"

        else:
            dependency_status = "inconclusive"

        dependency_explanation = (
            "Active Directory depends on DNS. The available DNS "
            "service observations do not establish successful "
            "domain resolution, authentication, or recovery."
        )

    elif ad_observations and not dns_observations:
        dependency_status = "missing_dns_evidence"

        dependency_explanation = (
            "Active Directory evidence exists, but no DNS service "
            "evidence was supplied to assess this dependency."
        )

        risks.append(
            "DNS dependency evidence is missing for Active Directory."
        )

    if ad_observations and dns_observations:
        dns_statuses = {
            item["status"] for item in dns_observations
        }

        if (
            "running" in dns_statuses
            and ({"stopped", "failed"} & dns_statuses)
        ):
            dependency_status = "contradiction_detected"

            risks.append(
                "DNS has conflicting service status observations. "
                "The Active Directory dependency cannot be reliably assessed."
            )

            recommendations.append(
                "Ask an authorised administrator to reconcile "
                "the conflicting DNS evidence."
            )

        elif "stopped" in dns_statuses or "failed" in dns_statuses:
            dependency_status = "risk_identified"

            risks.append(
                "DNS has evidence of failure, creating a potential "
                "dependency risk for Active Directory."
            )

        elif dns_statuses == {"running"}:
            dependency_status = "dns_running_observed"

        else:
            dependency_status = "inconclusive"

        dependency_explanation = (
            "Active Directory depends on DNS. The available DNS "
            "service observations do not establish successful "
            "domain resolution, authentication, or recovery."
        )

    elif ad_observations and not dns_observations:
        dependency_status = "missing_dns_evidence"

        dependency_explanation = (
            "Active Directory evidence exists, but no DNS service "
            "evidence was supplied to assess this dependency."
        )

        risks.append(
            "DNS dependency evidence is missing for Active Directory."
        )

    else:
        dependency_status = "not_assessed"

        dependency_explanation = (
            "Active Directory service evidence was not supplied. "
            "Its operational state and DNS dependency could not be assessed."
        )

    dependency_analysis = [{
        "dependency": "Active Directory depends on DNS",
        "status": dependency_status,
        "explanation": dependency_explanation,
    }]

    # Evaluate evidence freshness only when an approved
    # freshness policy has been supplied.

    timestamp_assessment = []

    for timestamp in timestamps:
        parsed = _parse_timestamp(timestamp)

        freshness_result = evaluate_evidence_freshness(
            collected_at=timestamp,
            max_age_days=max_age_days,
            reference_time=reference_time,
        )

        timestamp_assessment.append({
            "timestamp": timestamp,
            "valid": parsed is not None,
            "freshness": freshness_result["status"],
            "age_days": freshness_result["age_days"],
            "max_age_days": freshness_result["max_age_days"],
            "explanation": freshness_result["explanation"],
        })

    # Confidence measures successful evidence collection only.
    # It is not a measure of infrastructure health or recovery success.

    collection_success_rate = (
        successful_records / len(records)
    ) * 100

    confidence_score = round(collection_success_rate)

    confidence_breakdown = {
        "metric": "evidence_collection_confidence",
        "calculation": (
            "Successful evidence records / records received × 100"
        ),
        "collection_success": {
            "status": "evaluated",
            "score_percentage": confidence_score,
            "successful_records": successful_records,
            "records_received": len(records),
        },
        "source_provenance": {
            "status": "not_verified",
            "explanation": (
                "Collection type labels alone do not authenticate "
                "the origin or integrity of evidence."
            ),
        },
        "service_coverage": {
            "status": "not_evaluated",
            "explanation": (
                "No approved asset-role service baseline was supplied."
            ),
        },
        "freshness": {
            "status": (
                "evaluated" if max_age_days is not None
                else "not_evaluated"
            ),
            "explanation": (
                "Freshness is assessed separately using the supplied "
                "evidence freshness policy."
                if max_age_days is not None
                else "No approved evidence freshness policy was provided."
            ),
        },
    }

    if failed_records:
        findings.append(
            f"{failed_records} evidence record(s) did not report successful collection."
        )

    if not findings and not risks:
        findings.append(
            "No service failure was identified in the supplied evidence. "
            "This does not establish complete service coverage or recovery readiness."
        )

    recommendations.append(
        "Obtain documented backup results and evidence of a completed recovery test."
    )

    recommendations.append(
        "Perform recovery rehearsals in an isolated environment "
        "with authorised administrator oversight."
    )

    limitations = [
        "Evidence collection success does not prove infrastructure recovery.",
        "Evidence freshness has not been evaluated against an approved policy."
        if max_age_days is None
        else "Evidence freshness was assessed against the supplied policy.",
        "No approved asset-role service baseline was supplied, so service coverage was not evaluated.",
        "Source provenance has not been independently authenticated.",
        "Only explicitly supplied service observations were assessed.",
        "No successful recovery claim can be made without a completed and verified recovery test.",
    ]

    if any(
        record.get("collection_type") == "simulated"
        for record in records
    ):
        limitations.append(
            "One or more evidence records are simulated and do not represent live infrastructure inspection."
        )

    return {
        "asset": {
            "id": asset.get("id"),
            "asset_name": asset.get("asset_name"),
            "hostname": asset.get("hostname"),
            "operating_system": asset.get("operating_system"),
            "environment": asset.get("environment"),
        },
        "assessment_status": "assessment_completed",
        "confidence": confidence_score,
        "confidence_breakdown": confidence_breakdown,
        "evidence_summary": {
            "records_received": len(records),
            "successful_records": successful_records,
            "failed_records": failed_records,
            "collection_types": sorted(collection_types),
            "timestamps": timestamp_assessment,
        },
        "service_health": service_health,
        "dependency_analysis": dependency_analysis,
        "findings": findings,
        "risks": risks,
        "recommendations": recommendations,
        "recovery_verified": False,
"recovery_gap_report": _build_recovery_gap_report(
    dependency_status
),
        "limitations": limitations,
        "disclaimer": (
            "This assessment evaluates available evidence only. "
            "It does not prove successful disaster recovery. "
            "Recommendations require authorised administrator review."
        ),
    }
