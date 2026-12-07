"""Unit tests: validation rules and the access policy, with no web server involved."""

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from app.models import AccessRequest, AccessRequestCreate, CurrentUser
from app.policy import AlreadyDecided, DecisionNotAllowed, check_can_decide, evaluate

REASON = "Need this to do my daily work on the project"


def make(**overrides) -> AccessRequestCreate:
    data = {"app": "vpn", "access_level": "read", "justification": REASON, "duration_days": 30}
    data.update(overrides)
    return AccessRequestCreate.model_validate(data)


def stored(**overrides) -> AccessRequest:
    data = {
        "id": 1,
        "requester_email": "alice@example.com",
        "app": "vpn",
        "access_level": "write",
        "justification": REASON,
        "duration_days": 30,
        "status": "pending",
        "required_role": "manager",
        "policy_reason": "test",
        "created_at": datetime.now(UTC),
    }
    data.update(overrides)
    return AccessRequest.model_validate(data)


def user(email: str, *roles: str) -> CurrentUser:
    return CurrentUser(email=email, name=email, roles=frozenset(roles))


# ---------------- validation ----------------


def test_input_is_cleaned():
    req = make(app="  VPN ", access_level=" Read", justification="  Need   this to do my daily   work  ")
    assert req.app == "vpn"
    assert req.access_level == "read"
    assert req.justification == "Need this to do my daily work"


def test_short_justification_after_cleaning_is_rejected():
    with pytest.raises(ValidationError):
        make(justification="   too    short    ")


def test_admin_only_on_allowed_apps():
    with pytest.raises(ValidationError, match="admin access is not available for teams"):
        make(app="teams", access_level="admin")


def test_admin_access_is_time_limited():
    with pytest.raises(ValidationError, match="at most 30 days"):
        make(app="github", access_level="admin", duration_days=90)
    assert make(app="github", access_level="admin", duration_days=30).duration_days == 30


def test_unknown_fields_are_rejected():
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        make(approved=True)


# ---------------- policy ----------------


@pytest.mark.parametrize(
    ("app", "level", "auto", "role"),
    [
        ("teams", "read", True, None),
        ("sharepoint", "read", True, None),
        ("teams", "write", False, "manager"),
        ("vpn", "read", False, "manager"),
        ("github", "write", False, "manager"),
        ("github", "admin", False, "it_admin"),
        ("admin_portal", "read", False, "it_admin"),
    ],
)
def test_policy_routes_requests(app, level, auto, role):
    result = evaluate(make(app=app, access_level=level, duration_days=10))
    assert result.auto_approve is auto
    assert result.required_role == role


def test_cannot_decide_own_request():
    with pytest.raises(DecisionNotAllowed, match="your own request"):
        check_can_decide(user("alice@example.com", "manager"), stored())


def test_manager_cannot_decide_it_admin_request():
    with pytest.raises(DecisionNotAllowed, match="it_admin"):
        check_can_decide(user("maya@example.com", "manager"), stored(required_role="it_admin"))


def test_it_admin_can_decide_manager_request():
    check_can_decide(user("ivan@example.com", "it_admin"), stored(required_role="manager"))


def test_cannot_decide_twice():
    with pytest.raises(AlreadyDecided):
        check_can_decide(user("maya@example.com", "manager"), stored(status="approved"))
