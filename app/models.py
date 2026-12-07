"""Pydantic models: what the API accepts, stores and returns."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.config import ADMIN_ALLOWED_APPS, MAX_ADMIN_DAYS

AppName = Literal["teams", "outlook", "sharepoint", "vpn", "github", "admin_portal"]
AccessLevel = Literal["read", "write", "admin"]
Role = Literal["employee", "manager", "it_admin"]
Status = Literal["pending", "approved", "rejected"]


class AccessRequestCreate(BaseModel):
    """Body of POST /requests. Unknown fields are rejected, not silently ignored."""

    model_config = ConfigDict(extra="forbid")

    app: AppName = Field(description="Application the employee needs.")
    access_level: AccessLevel = Field(default="read", description="Permission level requested.")
    justification: str = Field(min_length=20, max_length=500, description="Business reason, at least 20 characters.")
    duration_days: int = Field(ge=1, le=365, description="How long the access is needed, 1 to 365 days.")

    # ---------- before validators: clean input ----------

    @field_validator("app", "access_level", mode="before")
    @classmethod
    def clean_choice(cls, value):
        if isinstance(value, str):
            return value.strip().lower()
        return value

    @field_validator("justification", mode="before")
    @classmethod
    def clean_justification(cls, value):
        # strip BEFORE min_length runs, so "   short   " cannot pass on spaces
        if isinstance(value, str):
            return " ".join(value.split())
        return value

    # ---------- business rules ----------

    @model_validator(mode="after")
    def admin_only_on_allowed_apps(self):
        if self.access_level == "admin" and self.app not in ADMIN_ALLOWED_APPS:
            raise ValueError(
                f"admin access is not available for {self.app}; only {', '.join(sorted(ADMIN_ALLOWED_APPS))} support it"
            )
        return self

    @model_validator(mode="after")
    def admin_access_is_time_limited(self):
        if self.access_level == "admin" and self.duration_days > MAX_ADMIN_DAYS:
            raise ValueError(f"admin access can be granted for at most {MAX_ADMIN_DAYS} days, got {self.duration_days}")
        return self


class DecisionIn(BaseModel):
    """Body of POST /requests/{id}/decision. A comment is required for the audit trail."""

    model_config = ConfigDict(extra="forbid")

    decision: Literal["approve", "reject"]
    comment: str = Field(min_length=5, max_length=300, description="Why the decision was made.")

    @field_validator("comment", mode="before")
    @classmethod
    def clean_comment(cls, value):
        if isinstance(value, str):
            return value.strip()
        return value


class AccessRequest(BaseModel):
    """A stored request, as returned by the API."""

    id: int
    requester_email: str
    app: AppName
    access_level: AccessLevel
    justification: str
    duration_days: int
    status: Status
    required_role: Role | None = Field(
        description="Role needed to approve it; null when it was approved automatically."
    )
    policy_reason: str
    decided_by: str | None = None
    decision_comment: str | None = None
    created_at: datetime
    decided_at: datetime | None = None


class AuditEvent(BaseModel):
    """One line of the audit trail: who did what, when."""

    id: int
    request_id: int
    actor: str
    action: Literal["created", "auto_approved", "approved", "rejected"]
    detail: str
    at: datetime


class CurrentUser(BaseModel):
    """The signed in user, as the identity provider describes them."""

    model_config = ConfigDict(frozen=True)

    email: str
    name: str
    roles: frozenset[Role]

    def has_any_role(self, *roles: Role) -> bool:
        return bool(self.roles & set(roles))
