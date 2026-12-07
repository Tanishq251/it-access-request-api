"""Authentication (who are you?) and authorization (what may you do?).

This project SIMULATES single sign on: a small dictionary plays the role of
the identity provider and maps bearer tokens to users and roles.

In production, the token would be a JWT issued by an identity provider such as
Microsoft Entra ID (OpenID Connect). The API would verify its signature with the
provider's public keys, and check the issuer, audience and expiry, before
trusting the user and the roles inside it. Only this file would change.
"""

from typing import Annotated

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.models import CurrentUser, Role

# Demo identity provider. These tokens are fake and only for local testing.
DEMO_USERS: dict[str, CurrentUser] = {
    "demo-token-alice": CurrentUser(email="alice@example.com", name="Alice (employee)", roles=frozenset({"employee"})),
    "demo-token-maya": CurrentUser(
        email="maya@example.com", name="Maya (manager)", roles=frozenset({"employee", "manager"})
    ),
    "demo-token-ivan": CurrentUser(
        email="ivan@example.com", name="Ivan (IT admin)", roles=frozenset({"employee", "it_admin"})
    ),
}

# auto_error=False: we return our own 401 instead of FastAPI's default response.
bearer_scheme = HTTPBearer(auto_error=False)


def get_current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
) -> CurrentUser:
    """Authenticate: turn the Authorization header into a user, or answer 401."""
    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="missing bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    user = DEMO_USERS.get(credentials.credentials)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


def require_any_role(*roles: Role):
    """Authorize: build a dependency that answers 403 unless the user has one of `roles`."""

    def checker(user: Annotated[CurrentUser, Depends(get_current_user)]) -> CurrentUser:
        if not user.has_any_role(*roles):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"requires one of these roles: {', '.join(roles)}",
            )
        return user

    return checker
