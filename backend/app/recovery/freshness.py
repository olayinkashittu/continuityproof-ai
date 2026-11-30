from datetime import datetime, timezone


def evaluate_evidence_freshness(
    collected_at,
    max_age_days=None,
    reference_time=None,
):
    """
    Evaluate evidence freshness against an approved policy.

    No expiry period is assumed when max_age_days is not provided.
    """

    if not isinstance(collected_at, str) or not collected_at.strip():
        return {
            "status": "unknown",
            "age_days": None,
            "max_age_days": max_age_days,
            "explanation": "Evidence timestamp is missing.",
        }

    try:
        timestamp = datetime.fromisoformat(
            collected_at.replace("Z", "+00:00")
        )

        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)

    except ValueError:
        return {
            "status": "invalid_timestamp",
            "age_days": None,
            "max_age_days": max_age_days,
            "explanation": "Evidence timestamp is invalid.",
        }

    if max_age_days is None:
        return {
            "status": "not_evaluated",
            "age_days": None,
            "max_age_days": None,
            "explanation": (
                "No approved evidence freshness policy was provided."
            ),
        }

    if (
        not isinstance(max_age_days, (int, float))
        or isinstance(max_age_days, bool)
        or max_age_days < 0
    ):
        raise ValueError(
            "max_age_days must be a non-negative number."
        )

    if reference_time is None:
        reference_time = datetime.now(timezone.utc)

    if reference_time.tzinfo is None:
        reference_time = reference_time.replace(
            tzinfo=timezone.utc
        )

    age_seconds = (
        reference_time - timestamp
    ).total_seconds()

    age_days = age_seconds / 86400

    if age_days < 0:
        return {
            "status": "invalid_timestamp",
            "age_days": round(age_days, 2),
            "max_age_days": max_age_days,
            "explanation": (
                "Evidence timestamp is in the future "
                "relative to the assessment time."
            ),
        }

    if age_days > max_age_days:
        status = "outdated"
        explanation = (
            "Evidence exceeds the approved freshness period."
        )
    else:
        status = "current"
        explanation = (
            "Evidence is within the approved freshness period."
        )

    return {
        "status": status,
        "age_days": round(age_days, 2),
        "max_age_days": max_age_days,
        "explanation": explanation,
}