"""Core mapping logic: CloudTrail event → OCSF event."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from ocsfify.classifiers import classify_event, get_activity_id, get_severity

# CloudTrail fields that we explicitly map to OCSF.
# Everything else ends up in the ``unmapped`` dict.
_MAPPED_FIELDS: frozenset[str] = frozenset({
    "eventTime",
    "eventName",
    "eventSource",
    "userIdentity",
    "requestID",
    "awsRegion",
    "sourceIPAddress",
    "userAgent",
    "errorCode",
    "errorMessage",
    "responseElements",
})


def _parse_epoch_ms(event_time: str) -> int:
    """Convert an ISO-8601 eventTime string to epoch milliseconds.

    Args:
        event_time: CloudTrail ``eventTime`` value, e.g. ``"2024-01-15T10:30:00Z"``.

    Returns:
        Integer epoch milliseconds.
    """
    dt = datetime.fromisoformat(event_time.replace("Z", "+00:00"))
    return int(dt.timestamp() * 1000)


def _extract_unmapped(raw_event: dict) -> dict[str, Any]:
    """Return all CloudTrail fields that are not explicitly mapped.

    Args:
        raw_event: The full raw CloudTrail event dict.

    Returns:
        A dict containing only the keys not in ``_MAPPED_FIELDS``.
    """
    return {k: v for k, v in raw_event.items() if k not in _MAPPED_FIELDS}


def _derive_auth_status(raw_event: dict) -> str:
    """Derive authentication status from responseElements or errorCode.

    Args:
        raw_event: The full raw CloudTrail event dict.

    Returns:
        ``"Success"`` or ``"Failure"``.
    """
    response_elements = raw_event.get("responseElements")
    if isinstance(response_elements, dict):
        console_login = response_elements.get("ConsoleLogin")
        if console_login == "Success":
            return "Success"
        if console_login == "Failure":
            return "Failure"

    if raw_event.get("errorCode"):
        return "Failure"
    return "Success"


def _build_actor(user_identity: dict) -> dict[str, Any]:
    """Build the OCSF ``actor`` object from CloudTrail ``userIdentity``.

    Args:
        user_identity: The ``userIdentity`` dict from a CloudTrail event.

    Returns:
        OCSF-structured actor dict.
    """
    actor: dict[str, Any] = {
        "user": {
            "type": user_identity.get("type"),
            "uid": user_identity.get("principalId"),
            "name": user_identity.get("arn"),
        },
        "session": {},
    }

    session_context = user_identity.get("sessionContext")
    if isinstance(session_context, dict):
        session_issuer = session_context.get("sessionIssuer")
        if isinstance(session_issuer, dict):
            actor["session"]["issuer"] = session_issuer.get("arn")

    return actor


def map_event(raw_event: dict) -> dict[str, Any]:
    """Map a single CloudTrail event to an OCSF-structured dict.

    Uses :func:`~ocsfify.classifiers.classify_event` to choose between
    API Activity (3002) and Authentication (1001), and
    :func:`~ocsfify.classifiers.get_severity` for severity.

    Args:
        raw_event: A single raw CloudTrail event dict.

    Returns:
        A dict conforming to the target OCSF class schema.
    """
    ocsf_class = classify_event(raw_event)
    event_name: str = raw_event.get("eventName", "")
    event_source: str = raw_event.get("eventSource", "")
    user_identity: dict = raw_event.get("userIdentity", {})
    error_code: str | None = raw_event.get("errorCode")

    # Determine status
    if ocsf_class == "authentication":
        status = _derive_auth_status(raw_event)
    else:
        status = "Failure" if error_code else "Success"

    ocsf_event: dict[str, Any] = {
        # Class metadata
        "class_uid": 1001 if ocsf_class == "authentication" else 3002,
        "class_name": "Authentication" if ocsf_class == "authentication" else "API Activity",
        "category_uid": 3,
        "category_name": "Audit Activity",
        # Timestamps
        "time": _parse_epoch_ms(raw_event.get("eventTime", "1970-01-01T00:00:00Z")),
        # Descriptive
        "message": f"{event_name} on {event_source}",
        "severity_id": get_severity(event_name),
        "activity_id": get_activity_id(event_name, ocsf_class),
        # Actor
        "actor": _build_actor(user_identity),
        # API details
        "api": {
            "operation": event_name,
            "service": {
                "name": event_source,
            },
            "request": {
                "uid": raw_event.get("requestID"),
            },
        },
        # Cloud context
        "cloud": {
            "account": {
                "uid": user_identity.get("accountId"),
            },
            "region": raw_event.get("awsRegion"),
        },
        # Network / request
        "src_endpoint": {
            "ip": raw_event.get("sourceIPAddress"),
        },
        "http_request": {
            "user_agent": raw_event.get("userAgent"),
        },
        # Status
        "status": status,
        "status_code": error_code,
        # Unmapped
        "unmapped": _extract_unmapped(raw_event),
    }

    return ocsf_event
