"""IT Access Request API.

Run:   uvicorn app.main:create_app --factory --reload
Docs:  http://127.0.0.1:8000/docs
"""

from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Query, status
from fastapi.responses import RedirectResponse

from app import policy
from app.auth import get_current_user, require_any_role
from app.config import database_path
from app.database import Repository
from app.models import AccessRequest, AccessRequestCreate, AuditEvent, CurrentUser, DecisionIn, Status

User = Annotated[CurrentUser, Depends(get_current_user)]
Approver = Annotated[CurrentUser, Depends(require_any_role(*policy.APPROVER_ROLES))]


def create_app(db_path: str | None = None) -> FastAPI:
    """Build the app. Tests pass a temporary database path; production uses the default."""
    repo = Repository(db_path or database_path())
    app = FastAPI(
        title="IT Access Request API",
        version="1.0.0",
        description="Employees request app access; a policy decides who must approve; every step is audited.",
    )

    def load_visible_request(request_id: int, user: CurrentUser) -> AccessRequest:
        """Fetch a request the user is allowed to see, or answer 404 / 403."""
        request = repo.get_request(request_id)
        if request is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, f"request {request_id} not found")
        if not policy.can_view(user, request):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "you can only view your own requests")
        return request

    @app.get("/", include_in_schema=False)
    def root() -> RedirectResponse:
        """Send visitors of the bare URL to the interactive docs."""
        return RedirectResponse("/docs")

    @app.get("/health", tags=["system"])
    def health() -> dict[str, str]:
        """Liveness check for load balancers and monitoring. No login needed."""
        return {"status": "ok"}

    @app.get("/me", tags=["auth"])
    def me(user: User) -> CurrentUser:
        """Who the token belongs to, and their roles."""
        return user

    @app.post("/requests", status_code=status.HTTP_201_CREATED, tags=["requests"])
    def create_request(body: AccessRequestCreate, user: User) -> AccessRequest:
        """Submit a request. Low risk requests are approved at once; others wait for an approver."""
        result = policy.evaluate(body)
        return repo.create_request(user.email, body, result)

    @app.get("/requests", tags=["requests"])
    def list_requests(
        user: User,
        status_filter: Annotated[Status | None, Query(alias="status")] = None,
        mine: bool = False,
    ) -> list[AccessRequest]:
        """Employees see their own requests. Approvers see everyone's, unless mine=true."""
        is_approver = user.has_any_role(*policy.APPROVER_ROLES)
        requester = None if (is_approver and not mine) else user.email
        return repo.list_requests(requester=requester, status=status_filter)

    @app.get("/requests/{request_id}", tags=["requests"])
    def get_request(request_id: int, user: User) -> AccessRequest:
        return load_visible_request(request_id, user)

    @app.post("/requests/{request_id}/decision", tags=["approvals"])
    def decide(request_id: int, body: DecisionIn, approver: Approver) -> AccessRequest:
        """Approve or reject a pending request. Needs the role the policy asked for."""
        request = repo.get_request(request_id)
        if request is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, f"request {request_id} not found")
        try:
            policy.check_can_decide(approver, request)
            return repo.decide(request_id, body.decision == "approve", approver.email, body.comment)
        except policy.DecisionNotAllowed as e:
            raise HTTPException(status.HTTP_403_FORBIDDEN, str(e)) from e
        except policy.AlreadyDecided as e:
            raise HTTPException(status.HTTP_409_CONFLICT, str(e)) from e

    @app.get("/requests/{request_id}/audit", tags=["requests"])
    def audit(request_id: int, user: User) -> list[AuditEvent]:
        """Full history of a request: who created it, who decided, and why."""
        load_visible_request(request_id, user)
        return repo.audit_events(request_id)

    return app
