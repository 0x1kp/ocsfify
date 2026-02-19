"""Tests for ocsfify.classifiers."""

from ocsfify.classifiers import classify_event, get_severity


class TestClassifyEvent:
    """Tests for classify_event()."""

    def test_console_login_returns_authentication(self) -> None:
        event = {"eventName": "ConsoleLogin"}
        assert classify_event(event) == "authentication"

    def test_assume_role_returns_authentication(self) -> None:
        event = {"eventName": "AssumeRole"}
        assert classify_event(event) == "authentication"

    def test_describe_instances_returns_api_activity(self) -> None:
        event = {"eventName": "DescribeInstances"}
        assert classify_event(event) == "api_activity"

    def test_get_object_returns_api_activity(self) -> None:
        event = {"eventName": "GetObject"}
        assert classify_event(event) == "api_activity"

    def test_stop_logging_returns_api_activity(self) -> None:
        event = {"eventName": "StopLogging"}
        assert classify_event(event) == "api_activity"

    def test_missing_event_name_returns_api_activity(self) -> None:
        event: dict = {}
        assert classify_event(event) == "api_activity"


class TestGetSeverity:
    """Tests for get_severity()."""

    def test_stop_logging_is_high_severity(self) -> None:
        assert get_severity("StopLogging") == 4

    def test_delete_trail_is_high_severity(self) -> None:
        assert get_severity("DeleteTrail") == 4

    def test_create_user_is_high_severity(self) -> None:
        assert get_severity("CreateUser") == 4

    def test_attach_user_policy_is_high_severity(self) -> None:
        assert get_severity("AttachUserPolicy") == 4

    def test_attach_role_policy_is_high_severity(self) -> None:
        assert get_severity("AttachRolePolicy") == 4

    def test_create_access_key_is_high_severity(self) -> None:
        assert get_severity("CreateAccessKey") == 4

    def test_put_event_selectors_is_high_severity(self) -> None:
        assert get_severity("PutEventSelectors") == 4

    def test_delete_bucket_policy_is_high_severity(self) -> None:
        assert get_severity("DeleteBucketPolicy") == 4

    def test_put_bucket_policy_is_high_severity(self) -> None:
        assert get_severity("PutBucketPolicy") == 4

    def test_get_object_is_informational(self) -> None:
        assert get_severity("GetObject") == 1

    def test_describe_instances_is_informational(self) -> None:
        assert get_severity("DescribeInstances") == 1

    def test_console_login_is_informational(self) -> None:
        assert get_severity("ConsoleLogin") == 1
