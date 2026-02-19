"""OCSF v1.1 field dataclasses for Class 3002 (API Activity) and Class 1001 (Authentication)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass
class User:
    """OCSF User object."""

    type: Optional[str] = None
    uid: Optional[str] = None
    name: Optional[str] = None


@dataclass
class Session:
    """OCSF Session object."""

    issuer: Optional[str] = None


@dataclass
class Actor:
    """OCSF Actor object."""

    user: User = field(default_factory=User)
    session: Session = field(default_factory=Session)


@dataclass
class Service:
    """OCSF Service object."""

    name: Optional[str] = None


@dataclass
class Request:
    """OCSF API Request object."""

    uid: Optional[str] = None


@dataclass
class Api:
    """OCSF API object."""

    operation: Optional[str] = None
    service: Service = field(default_factory=Service)
    request: Request = field(default_factory=Request)


@dataclass
class Account:
    """OCSF Cloud Account object."""

    uid: Optional[str] = None


@dataclass
class Cloud:
    """OCSF Cloud object."""

    account: Account = field(default_factory=Account)
    region: Optional[str] = None


@dataclass
class SrcEndpoint:
    """OCSF Source Endpoint object."""

    ip: Optional[str] = None


@dataclass
class HttpRequest:
    """OCSF HTTP Request object."""

    user_agent: Optional[str] = None


@dataclass
class ApiActivityEvent:
    """OCSF Class 3002 — API Activity event.

    See https://schema.ocsf.io/1.1.0/classes/api_activity for the full spec.
    Only fields listed in the project scope are implemented here.
    """

    class_uid: int = 3002
    class_name: str = "API Activity"
    category_uid: int = 3
    category_name: str = "Audit Activity"
    time: int = 0
    message: str = ""
    severity_id: int = 1
    activity_id: int = 0
    actor: Actor = field(default_factory=Actor)
    api: Api = field(default_factory=Api)
    cloud: Cloud = field(default_factory=Cloud)
    src_endpoint: SrcEndpoint = field(default_factory=SrcEndpoint)
    http_request: HttpRequest = field(default_factory=HttpRequest)
    status: str = "Success"
    status_code: Optional[str] = None
    unmapped: dict[str, Any] = field(default_factory=dict)


@dataclass
class AuthenticationEvent:
    """OCSF Class 1001 — Authentication event.

    See https://schema.ocsf.io/1.1.0/classes/authentication for the full spec.
    Only fields listed in the project scope are implemented here.
    """

    class_uid: int = 1001
    class_name: str = "Authentication"
    category_uid: int = 3
    category_name: str = "Audit Activity"
    time: int = 0
    message: str = ""
    severity_id: int = 1
    activity_id: int = 0
    actor: Actor = field(default_factory=Actor)
    api: Api = field(default_factory=Api)
    cloud: Cloud = field(default_factory=Cloud)
    src_endpoint: SrcEndpoint = field(default_factory=SrcEndpoint)
    http_request: HttpRequest = field(default_factory=HttpRequest)
    status: str = "Success"
    status_code: Optional[str] = None
    unmapped: dict[str, Any] = field(default_factory=dict)
