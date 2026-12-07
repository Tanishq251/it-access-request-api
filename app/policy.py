"""Access policy: who must approve what, and who is allowed to decide.

Kept separate from the web layer so the rules can be read and tested on their own.
"""

from dataclasses import dataclass

from app.config import LOW_RISK_APPS
from app.models import AccessRequest, AccessRequestCreate, CurrentUser, Role

APPROVER_ROLES: tuple[Role, ...] = ("manager", "it_admin")


class DecisionNotAllowed(Exception):
    """The user may not decide this request (maps to HTTP 403)."""


class AlreadyDecided(Exception):
    """The request is no longer pending (maps to HTTP 409)."""


@dataclass(frozen=True)
class PolicyResult:
    auto_approve: bool
    required_role: Role | None
    reason: str


def evaluate(request: AccessRequestCreate) -> PolicyResult:
    """Decide how a new request must be handled.

    Order matters: the most privileged cases are checked first.
    """
    if request.access_level == "admin" or request.app == "admin_portal":
        return PolicyResult(
            auto_approve=False,
            required_role="it_admin",
            reason="admin level access or the admin portal needs IT admin approval",
        )
    if request.access_level == "read" and request.app in LOW_RISK_APPS:
        return PolicyResult(
            auto_approve=True,
            required_role=None,
            reason=f"read access to {request.app} is low risk and approved automatically",
        )
    return PolicyResult(
        auto_approve=False,
        required_role="manager",
        reason=f"{request.access_level} access to {request.app} needs manager approval",
    )


def check_can_decide(user: CurrentUser, request: AccessRequest) -> None:
    """Raise if `user` may not approve or reject `request`.

    Rules:
      1. Only pending requests can be decided.
      2. Nobody decides their own request (separation of duties).
      3. The user needs the role the policy asked for. An IT admin may also
         decide requests that only need a manager.
    """
    if request.status != "pending":
        raise AlreadyDecided(f"request {request.id} is already {request.status}")
    if user.email == request.requester_email:
        raise DecisionNotAllowed("you cannot decide your own request")
    allowed = {request.required_role}
    if request.required_role == "manager":
        allowed.add("it_admin")
    if not user.has_any_role(*allowed):
        raise DecisionNotAllowed(f"this request needs a user with role '{request.required_role}'")


def can_view(user: CurrentUser, request: AccessRequest) -> bool:
    """Requesters see their own requests; approvers see all."""
    return user.email == request.requester_email or user.has_any_role(*APPROVER_ROLES)
