"""Classify CloudTrail events into OCSF classes and determine severity."""

from __future__ import annotations

# Events that map to OCSF Class 1001 (Authentication)
_AUTHENTICATION_EVENTS: frozenset[str] = frozenset({"ConsoleLogin", "AssumeRole"})

# Events considered high severity (severity_id 4)
_HIGH_SEVERITY_EVENTS: frozenset[str] = frozenset({
    "StopLogging",
    "DeleteTrail",
    "PutEventSelectors",
    "CreateUser",
    "AttachUserPolicy",
    "AttachRolePolicy",
    "CreateAccessKey",
    "DeleteBucketPolicy",
    "PutBucketPolicy",
})


def classify_event(event: dict) -> str:
    """Determine which OCSF class a CloudTrail event maps to.

    Args:
        event: A raw CloudTrail event dict.

    Returns:
        ``"authentication"`` for ConsoleLogin/AssumeRole events,
        ``"api_activity"`` for everything else.
    """
    event_name: str = event.get("eventName", "")
    if event_name in _AUTHENTICATION_EVENTS:
        return "authentication"
    return "api_activity"


def get_severity(event_name: str) -> int:
    """Return the OCSF severity_id for a given CloudTrail eventName.

    Args:
        event_name: The CloudTrail ``eventName`` string.

    Returns:
        ``4`` (High) for security-sensitive events, ``1`` (Informational)
        for all others.
    """
    if event_name in _HIGH_SEVERITY_EVENTS:
        return 4
    return 1


def get_activity_id(event_name: str, ocsf_class: str) -> int:
    """Map a CloudTrail eventName to an OCSF activity_id.

    For Authentication events:
        - ConsoleLogin → 1 (Logon)
        - AssumeRole  → 2 (Logon: AssumeRole)

    For API Activity events, a simple heuristic based on common prefixes:
        - Create/Put/Run/Start → 1 (Create)
        - Read/Get/Describe/List → 2 (Read)
        - Update/Modify        → 3 (Update)
        - Delete/Remove/Terminate → 4 (Delete)
        - Other                → 0 (Unknown)

    Args:
        event_name: The CloudTrail ``eventName``.
        ocsf_class: ``"authentication"`` or ``"api_activity"``.

    Returns:
        An integer OCSF activity_id.
    """
    if ocsf_class == "authentication":
        if event_name == "ConsoleLogin":
            return 1
        if event_name == "AssumeRole":
            return 2
        return 0

    # API Activity heuristic mapping
    _create_prefixes = ("Create", "Put", "Run", "Start", "Attach")
    _read_prefixes = ("Get", "Describe", "List", "Lookup", "Head")
    _update_prefixes = ("Update", "Modify")
    _delete_prefixes = ("Delete", "Remove", "Terminate", "Stop", "Detach")

    if event_name.startswith(_create_prefixes):
        return 1  # Create
    if event_name.startswith(_read_prefixes):
        return 2  # Read
    if event_name.startswith(_update_prefixes):
        return 3  # Update
    if event_name.startswith(_delete_prefixes):
        return 4  # Delete
    return 0  # Unknown
