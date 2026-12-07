import pytest
from fastapi.testclient import TestClient

from app.main import create_app

ALICE = {"Authorization": "Bearer demo-token-alice"}  # employee
MAYA = {"Authorization": "Bearer demo-token-maya"}  # manager
IVAN = {"Authorization": "Bearer demo-token-ivan"}  # IT admin


@pytest.fixture
def client(tmp_path):
    """A fresh app with its own empty database for every test."""
    app = create_app(db_path=str(tmp_path / "test.db"))
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def new_request(client):
    """Helper: submit a request as a user and return the JSON response."""

    def _submit(headers, **overrides):
        body = {
            "app": "vpn",
            "access_level": "read",
            "justification": "Need VPN to reach the internal ticketing system from home",
            "duration_days": 90,
        }
        body.update(overrides)
        response = client.post("/requests", json=body, headers=headers)
        assert response.status_code == 201, response.text
        return response.json()

    return _submit
