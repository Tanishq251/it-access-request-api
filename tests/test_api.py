"""End to end tests through HTTP: authentication, roles, the approval flow and the audit trail."""

from tests.conftest import ALICE, IVAN, MAYA

# ---------------- authentication vs authorization ----------------


def test_health_needs_no_login(client):
    assert client.get("/health").json() == {"status": "ok"}


def test_missing_token_is_401(client):
    response = client.get("/me")
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"


def test_wrong_token_is_401(client):
    assert client.get("/me", headers={"Authorization": "Bearer not-a-real-token"}).status_code == 401


def test_me_returns_roles(client):
    body = client.get("/me", headers=MAYA).json()
    assert body["email"] == "maya@example.com"
    assert set(body["roles"]) == {"employee", "manager"}


def test_employee_cannot_decide_is_403(client, new_request):
    request = new_request(MAYA)
    response = client.post(
        f"/requests/{request['id']}/decision",
        json={"decision": "approve", "comment": "looks fine"},
        headers=ALICE,
    )
    assert response.status_code == 403


# ---------------- creating requests ----------------


def test_low_risk_request_is_auto_approved(client, new_request):
    request = new_request(ALICE, app="teams", access_level="read")
    assert request["status"] == "approved"
    assert request["required_role"] is None
    assert request["decided_by"] == "policy"


def test_normal_request_waits_for_manager(new_request):
    request = new_request(ALICE)
    assert request["status"] == "pending"
    assert request["required_role"] == "manager"
    assert request["requester_email"] == "alice@example.com"  # taken from the token, not the body


def test_invalid_body_is_422_with_clear_message(client):
    response = client.post(
        "/requests",
        json={"app": "teams", "access_level": "admin", "justification": "x" * 25, "duration_days": 5},
        headers=ALICE,
    )
    assert response.status_code == 422
    assert "admin access is not available for teams" in response.text


def test_requester_email_cannot_be_faked_in_body(client):
    response = client.post(
        "/requests",
        json={"app": "vpn", "justification": "x" * 25, "duration_days": 5, "requester_email": "ceo@example.com"},
        headers=ALICE,
    )
    assert response.status_code == 422


# ---------------- approval flow ----------------


def test_manager_approves(client, new_request):
    request = new_request(ALICE)
    response = client.post(
        f"/requests/{request['id']}/decision",
        json={"decision": "approve", "comment": "Needed for on call duties"},
        headers=MAYA,
    )
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "approved"
    assert body["decided_by"] == "maya@example.com"


def test_cannot_approve_own_request(client, new_request):
    request = new_request(MAYA)
    response = client.post(
        f"/requests/{request['id']}/decision",
        json={"decision": "approve", "comment": "approving myself"},
        headers=MAYA,
    )
    assert response.status_code == 403
    assert "own request" in response.json()["detail"]


def test_admin_request_needs_it_admin(client, new_request):
    request = new_request(ALICE, app="github", access_level="admin", duration_days=7)
    url = f"/requests/{request['id']}/decision"
    decision = {"decision": "approve", "comment": "Release week, admin needed"}

    assert client.post(url, json=decision, headers=MAYA).status_code == 403  # manager: not enough
    assert client.post(url, json=decision, headers=IVAN).status_code == 200  # IT admin: allowed


def test_deciding_twice_is_409(client, new_request):
    request = new_request(ALICE)
    url = f"/requests/{request['id']}/decision"
    assert client.post(url, json={"decision": "reject", "comment": "Not needed now"}, headers=MAYA).status_code == 200
    second = client.post(url, json={"decision": "approve", "comment": "Changed my mind"}, headers=IVAN)
    assert second.status_code == 409


def test_unknown_request_is_404(client):
    response = client.post("/requests/999/decision", json={"decision": "approve", "comment": "whatever"}, headers=MAYA)
    assert response.status_code == 404


# ---------------- visibility ----------------


def test_employees_only_see_their_own_requests(client, new_request):
    new_request(ALICE)
    maya_request = new_request(MAYA)

    alice_list = client.get("/requests", headers=ALICE).json()
    assert {r["requester_email"] for r in alice_list} == {"alice@example.com"}
    assert client.get(f"/requests/{maya_request['id']}", headers=ALICE).status_code == 403


def test_approvers_see_all_and_can_filter(client, new_request):
    new_request(ALICE)  # pending
    new_request(ALICE, app="teams")  # auto approved
    assert len(client.get("/requests", headers=MAYA).json()) == 2
    pending = client.get("/requests", params={"status": "pending"}, headers=MAYA).json()
    assert [r["status"] for r in pending] == ["pending"]
    assert client.get("/requests", params={"mine": "true"}, headers=MAYA).json() == []


# ---------------- audit trail ----------------


def test_audit_trail_records_every_step(client, new_request):
    request = new_request(ALICE)
    client.post(
        f"/requests/{request['id']}/decision",
        json={"decision": "reject", "comment": "Use the shared drive instead"},
        headers=MAYA,
    )
    events = client.get(f"/requests/{request['id']}/audit", headers=ALICE).json()
    assert [(e["actor"], e["action"]) for e in events] == [
        ("alice@example.com", "created"),
        ("maya@example.com", "rejected"),
    ]
    assert events[1]["detail"] == "Use the shared drive instead"


def test_auto_approval_is_audited(client, new_request):
    request = new_request(ALICE, app="outlook")
    actions = [e["action"] for e in client.get(f"/requests/{request['id']}/audit", headers=ALICE).json()]
    assert actions == ["created", "auto_approved"]


def test_root_redirects_to_docs(client):
    response = client.get("/", follow_redirects=False)
    assert response.status_code in (302, 307)
    assert response.headers["location"] == "/docs"
