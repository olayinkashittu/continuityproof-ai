from datetime import datetime, timezone

import pytest

from backend.app.recovery.freshness import (
    evaluate_evidence_freshness,
)


def test_freshness_is_not_evaluated_without_policy():
    result = evaluate_evidence_freshness(
        "2026-11-30T10:00:00+00:00"
    )

    assert result["status"] == "not_evaluated"
    assert result["max_age_days"] is None


def test_current_evidence_is_identified():
    result = evaluate_evidence_freshness(
        collected_at="2026-11-29T10:00:00+00:00",
        max_age_days=7,
        reference_time=datetime(
            2026, 11, 30, 10, 0, tzinfo=timezone.utc
        ),
    )

    assert result["status"] == "current"
    assert result["age_days"] == 1


def test_outdated_evidence_is_identified():
    result = evaluate_evidence_freshness(
        collected_at="2026-11-01T10:00:00+00:00",
        max_age_days=7,
        reference_time=datetime(
            2026, 11, 30, 10, 0, tzinfo=timezone.utc
        ),
    )

    assert result["status"] == "outdated"
    assert result["age_days"] == 29


def test_invalid_timestamp_is_identified():
    result = evaluate_evidence_freshness(
        collected_at="not-a-valid-date",
        max_age_days=7,
    )

    assert result["status"] == "invalid_timestamp"


def test_missing_timestamp_is_identified():
    result = evaluate_evidence_freshness(
        collected_at=None,
        max_age_days=7,
    )

    assert result["status"] == "unknown"


def test_future_timestamp_is_not_treated_as_current():
    result = evaluate_evidence_freshness(
        collected_at="2026-12-01T10:00:00+00:00",
        max_age_days=7,
        reference_time=datetime(
            2026, 11, 30, 10, 0, tzinfo=timezone.utc
        ),
    )

    assert result["status"] == "invalid_timestamp"


def test_negative_freshness_policy_is_rejected():
    with pytest.raises(ValueError):
        evaluate_evidence_freshness(
            collected_at="2026-11-29T10:00:00+00:00",
            max_age_days=-1,
        )