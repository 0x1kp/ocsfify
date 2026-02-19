"""Tests for ocsfify.mapper."""

import json
import pathlib

import pytest

from ocsfify.mapper import map_event

_FIXTURES = pathlib.Path(__file__).parent / "fixtures" / "sample_cloudtrail.json"

# Required top-level OCSF fields that every event must contain.
_REQUIRED_FIELDS = [
    "class_uid",
    "class_name",
    "category_uid",
    "category_name",
    "time",
    "message",
    "severity_id",
    "activity_id",
    "actor",
    "api",
    "cloud",
    "src_endpoint",
    "http_request",
    "status",
    "unmapped",
]


@pytest.fixture()
def sample_events() -> list[dict]:
    """Load the 10 sample CloudTrail events from fixtures."""
    with open(_FIXTURES) as f:
        data = json.load(f)
    return data["Records"]


class TestMapEventRequiredFields:
    """Every mapped event must contain the required OCSF fields."""

    def test_all_required_fields_present(self, sample_events: list[dict]) -> None:
        for raw_event in sample_events:
            ocsf = map_event(raw_event)
            for field in _REQUIRED_FIELDS:
                assert field in ocsf, (
                    f"Missing field '{field}' for event {raw_event.get('eventName')}"
                )


class TestTimeField:
    """The time field must be epoch milliseconds, not an ISO string."""

    def test_time_is_epoch_milliseconds(self, sample_events: list[dict]) -> None:
        for raw_event in sample_events:
            ocsf = map_event(raw_event)
            assert isinstance(ocsf["time"], int), (
                f"time should be int, got {type(ocsf['time'])} for "
                f"{raw_event.get('eventName')}"
            )
            # Sanity: epoch ms for 2024-01-15 should be > 1.7 trillion
            assert ocsf["time"] > 1_700_000_000_000

    def test_time_not_iso_string(self, sample_events: list[dict]) -> None:
        for raw_event in sample_events:
            ocsf = map_event(raw_event)
            assert not isinstance(ocsf["time"], str)


class TestStatusMapping:
    """Test that status is correctly derived from errorCode / responseElements."""

    def test_successful_console_login(self) -> None:
        event = {
            "eventName": "ConsoleLogin",
            "eventSource": "signin.amazonaws.com",
            "eventTime": "2024-01-15T10:30:00Z",
            "userIdentity": {
                "type": "IAMUser",
                "principalId": "AIDA1",
                "arn": "arn:aws:iam::123456789012:user/alice",
                "accountId": "123456789012",
            },
            "requestID": "req-001",
            "awsRegion": "us-east-1",
            "sourceIPAddress": "203.0.113.10",
            "userAgent": "Mozilla/5.0",
            "responseElements": {"ConsoleLogin": "Success"},
        }
        ocsf = map_event(event)
        assert ocsf["status"] == "Success"

    def test_failed_event_has_failure_status(self) -> None:
        event = {
            "eventName": "GetObject",
            "eventSource": "s3.amazonaws.com",
            "eventTime": "2024-01-15T12:00:00Z",
            "userIdentity": {
                "type": "IAMUser",
                "principalId": "AIDA1",
                "arn": "arn:aws:iam::123456789012:user/alice",
                "accountId": "123456789012",
            },
            "requestID": "req-100",
            "awsRegion": "us-east-1",
            "sourceIPAddress": "203.0.113.10",
            "userAgent": "aws-cli/2.13.0",
            "errorCode": "AccessDenied",
            "errorMessage": "Access Denied",
        }
        ocsf = map_event(event)
        assert ocsf["status"] == "Failure"
        assert ocsf["status_code"] == "AccessDenied"

    def test_failed_console_login(self) -> None:
        event = {
            "eventName": "ConsoleLogin",
            "eventSource": "signin.amazonaws.com",
            "eventTime": "2024-01-15T10:35:00Z",
            "userIdentity": {
                "type": "IAMUser",
                "principalId": "AIDA2",
                "arn": "arn:aws:iam::123456789012:user/bob",
                "accountId": "123456789012",
            },
            "requestID": "req-002",
            "awsRegion": "us-east-1",
            "sourceIPAddress": "198.51.100.22",
            "userAgent": "Mozilla/5.0",
            "errorCode": "Failed authentication",
            "responseElements": {"ConsoleLogin": "Failure"},
        }
        ocsf = map_event(event)
        assert ocsf["status"] == "Failure"

    def test_success_when_no_error_code(self) -> None:
        event = {
            "eventName": "DescribeInstances",
            "eventSource": "ec2.amazonaws.com",
            "eventTime": "2024-01-15T13:00:00Z",
            "userIdentity": {
                "type": "IAMUser",
                "principalId": "AIDA3",
                "arn": "arn:aws:iam::123456789012:user/charlie",
                "accountId": "123456789012",
            },
            "requestID": "req-006",
            "awsRegion": "us-east-1",
            "sourceIPAddress": "203.0.113.10",
            "userAgent": "aws-sdk-java/2.20.0",
        }
        ocsf = map_event(event)
        assert ocsf["status"] == "Success"
        assert ocsf["status_code"] is None


class TestUnmappedFields:
    """Fields not in the explicit mapping should appear in unmapped."""

    def test_unmapped_fields_present(self, sample_events: list[dict]) -> None:
        for raw_event in sample_events:
            ocsf = map_event(raw_event)
            unmapped = ocsf["unmapped"]
            assert isinstance(unmapped, dict)
            # eventVersion is never mapped — it should appear in unmapped
            if "eventVersion" in raw_event:
                assert "eventVersion" in unmapped

    def test_mapped_fields_not_in_unmapped(self, sample_events: list[dict]) -> None:
        mapped_keys = {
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
        }
        for raw_event in sample_events:
            ocsf = map_event(raw_event)
            unmapped = ocsf["unmapped"]
            for key in mapped_keys:
                assert key not in unmapped, (
                    f"Mapped field '{key}' should not be in unmapped "
                    f"for event {raw_event.get('eventName')}"
                )


class TestClassAssignment:
    """Events must be assigned the correct OCSF class."""

    def test_console_login_gets_class_1001(self) -> None:
        event = {
            "eventName": "ConsoleLogin",
            "eventSource": "signin.amazonaws.com",
            "eventTime": "2024-01-15T10:30:00Z",
            "userIdentity": {"type": "IAMUser", "principalId": "A", "arn": "a", "accountId": "123456789012"},
            "requestID": "r1",
            "awsRegion": "us-east-1",
            "sourceIPAddress": "1.2.3.4",
            "userAgent": "ua",
        }
        ocsf = map_event(event)
        assert ocsf["class_uid"] == 1001
        assert ocsf["class_name"] == "Authentication"

    def test_describe_instances_gets_class_3002(self) -> None:
        event = {
            "eventName": "DescribeInstances",
            "eventSource": "ec2.amazonaws.com",
            "eventTime": "2024-01-15T13:00:00Z",
            "userIdentity": {"type": "IAMUser", "principalId": "A", "arn": "a", "accountId": "123456789012"},
            "requestID": "r1",
            "awsRegion": "us-east-1",
            "sourceIPAddress": "1.2.3.4",
            "userAgent": "ua",
        }
        ocsf = map_event(event)
        assert ocsf["class_uid"] == 3002
        assert ocsf["class_name"] == "API Activity"
