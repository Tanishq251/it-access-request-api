"""Edge cases: boundary values, odd input, auth corner cases and randomized dummy data.

Random tests use a fixed seed, so every run uses the same "random" data and a
failure can always be reproduced.
"""

import random

import pytest

from app.config import ADMIN_ALLOWED_APPS, APPS, LOW_RISK_APPS, MAX_ADMIN_DAYS
from tests.conftest import ALICE, IVAN, MAYA

REASON = "Need this to do my daily work on the project"
LEVELS = ("read", "write", "admin")


def body(**overrides):
    data = {"app": "vpn", "access_level": "read", "justification": REASON, "duration_days": 30}
    data.update(overrides)
    return data


def post(client, headers=ALICE, **overrides):
    return client.post("/requests", json=body(**overrides), headers=headers)


def expected_route(app: str, level: str) -> tuple[str, str | None]:
    """The policy, written out independently, to check the API against."""
    if level == "admin" or app == "admin_portal":
        return "pending", "it_admin"
    if level == "read" and app in LOW_RISK_APPS:
        return "approved", None
    return "pending", "manager"


# ---------------- boundary values ----------------


@pytest.mark.parametrize(
    ("length", "ok"),
    [(19, False), (20, True), (21, True), (499, True), (500, True), (501, False)],
)
def test_justification_length_boundaries(client, length, ok):
    response = post(client, justification="x" * length)
    assert response.status_code == (201 if ok else 422), response.text


@pytest.mark.parametrize(("days", "ok"), [(-1, False), (0, False), (1, True), (365, True), (366, False)])
def test_duration_boundaries(client, days, ok):
    assert post(client, duration_days=days).status_code == (201 if ok else 422)


@pytest.mark.parametrize(
    ("days", "ok"), [(MAX_ADMIN_DAYS - 1, True), (MAX_ADMIN_DAYS, True), (MAX_ADMIN_DAYS + 1, False)]
)
def test_admin_duration_boundaries(client, days, ok):
    response = post(client, app="github", access_level="admin", duration_days=days)
    assert response.status_code == (201 if ok else 422)


def test_very_large_duration_is_rejected(client):
    assert post(client, duration_days=10**12).status_code == 422


@pytest.mark.parametrize(("length", "ok"), [(4, False), (5, True), (300, True), (301, False)])
def test_decision_comment_boundaries(client, new_request, length, ok):
    req = new_request(ALICE, access_level="write")
    response = client.post(
        f"/requests/{req['id']}/decision", json={"decision": "approve", "comment": "c" * length}, headers=MAYA
    )
    assert response.status_code == (200 if ok else 422)


def test_comment_of_only_spaces_is_rejected(client, new_request):
    req = new_request(ALICE, access_level="write")
    response = client.post(
        f"/requests/{req['id']}/decision", json={"decision": "approve", "comment": "          "}, headers=MAYA
    )
    assert response.status_code == 422


# ---------------- odd but valid input ----------------


def test_whitespace_and_case_are_normalised(client):
    response = post(client, app="  VPN  ", access_level=" Write ", justification="  lots   of\n\tspaces " + REASON)
    assert response.status_code == 201
    data = response.json()
    assert (data["app"], data["access_level"]) == ("vpn", "write")
    assert "  " not in data["justification"]


def test_unicode_and_emoji_survive_round_trip(client):
    text = "Besoin d'accès pour le projet 🚀 — ネットワーク作業のため"
    created = post(client, justification=text).json()
    fetched = client.get(f"/requests/{created['id']}", headers=ALICE).json()
    assert fetched["justification"] == text


def test_sql_injection_text_is_stored_as_plain_text(client):
    text = "'); DROP TABLE requests; -- need access for real work"
    created = post(client, justification=text).json()
    assert client.get(f"/requests/{created['id']}", headers=ALICE).json()["justification"] == text
    assert client.get("/requests", headers=ALICE).status_code == 200  # table still there


def test_numeric_string_duration_is_accepted(client):
    response = post(client, duration_days="45")
    assert response.status_code == 201
    assert response.json()["duration_days"] == 45


# ---------------- bad input ----------------


@pytest.mark.parametrize(
    "overrides",
    [
        {"app": "slack"},
        {"app": ""},
        {"app": None},
        {"access_level": "owner"},
        {"duration_days": "abc"},
        {"duration_days": 1.5},
        {"duration_days": None},
        {"justification": None},
        {"justification": 12345678901234567890},
        {"app": "teams", "access_level": "admin"},  # admin not allowed on teams
        {"requester_email": "maya@example.com"},  # unknown field
        {"status": "approved"},  # cannot self-approve through the body
    ],
)
def test_bad_values_are_422(client, overrides):
    assert post(client, **overrides).status_code == 422


@pytest.mark.parametrize("missing", ["app", "justification", "duration_days"])
def test_missing_required_field_is_422(client, missing):
    data = body()
    del data[missing]
    assert client.post("/requests", json=data, headers=ALICE).status_code == 422


def test_access_level_defaults_to_read(client):
    data = body()
    del data["access_level"]
    response = client.post("/requests", json=data, headers=ALICE)
    assert response.status_code == 201
    assert response.json()["access_level"] == "read"


@pytest.mark.parametrize("raw", ["", "{", "not json", "[]", "null"])
def test_malformed_json_is_422(client, raw):
    headers = {**ALICE, "Content-Type": "application/json"}
    assert client.post("/requests", content=raw, headers=headers).status_code == 422


@pytest.mark.parametrize("decision", ["APPROVE", "maybe", "", None])
def test_invalid_decision_value_is_422(client, new_request, decision):
    req = new_request(ALICE, access_level="write")
    response = client.post(
        f"/requests/{req['id']}/decision", json={"decision": decision, "comment": "looks fine"}, headers=MAYA
    )
    assert response.status_code == 422


# ---------------- auth corner cases ----------------


@pytest.mark.parametrize(
    "header",
    [
        "Bearer ",
        "Bearer demo-token-ALICE",
        "Basic demo-token-alice",
        "demo-token-alice",
        "Bearer demo-token-alice-extra",
        "Bearer demo-token-mallory",
    ],
)
def test_bad_auth_headers_are_401(client, header):
    assert client.get("/me", headers={"Authorization": header}).status_code == 401


def test_health_and_docs_need_no_token(client):
    assert client.get("/health").status_code == 200
    assert client.get("/docs").status_code == 200


def test_employee_cannot_see_someone_elses_request_or_audit(client, new_request):
    req = new_request(MAYA, access_level="write")
    assert client.get(f"/requests/{req['id']}", headers=ALICE).status_code == 403
    assert client.get(f"/requests/{req['id']}/audit", headers=ALICE).status_code == 403


def test_it_admin_cannot_approve_own_admin_request(client, new_request):
    req = new_request(IVAN, app="github", access_level="admin", duration_days=7)
    response = client.post(
        f"/requests/{req['id']}/decision", json={"decision": "approve", "comment": "self service"}, headers=IVAN
    )
    assert response.status_code == 403


def test_auto_approved_request_cannot_be_decided_again(client, new_request):
    req = new_request(ALICE, app="teams", access_level="read")
    assert req["status"] == "approved"
    response = client.post(
        f"/requests/{req['id']}/decision", json={"decision": "reject", "comment": "changed my mind"}, headers=MAYA
    )
    assert response.status_code == 409


def test_rejected_request_cannot_be_approved_later(client, new_request):
    req = new_request(ALICE, access_level="write")
    url = f"/requests/{req['id']}/decision"
    assert client.post(url, json={"decision": "reject", "comment": "not needed"}, headers=MAYA).status_code == 200
    assert client.post(url, json={"decision": "approve", "comment": "try again"}, headers=IVAN).status_code == 409


# ---------------- ids and query parameters ----------------


@pytest.mark.parametrize(("request_id", "code"), [(0, 404), (-1, 404), (999999, 404), ("abc", 422), ("1.5", 422)])
def test_odd_request_ids(client, request_id, code):
    assert client.get(f"/requests/{request_id}", headers=MAYA).status_code == code


def test_decision_on_missing_request_is_404(client):
    response = client.post(
        "/requests/424242/decision", json={"decision": "approve", "comment": "ok fine"}, headers=MAYA
    )
    assert response.status_code == 404


def test_unknown_status_filter_is_422(client):
    assert client.get("/requests?status=archived", headers=MAYA).status_code == 422


def test_empty_database_lists_nothing(client):
    assert client.get("/requests", headers=MAYA).json() == []


def test_mine_true_limits_an_approver_to_their_own(client, new_request):
    new_request(ALICE, access_level="write")
    mine = new_request(MAYA, access_level="write")
    response = client.get("/requests?mine=true", headers=MAYA).json()
    assert [r["id"] for r in response] == [mine["id"]]


# ---------------- every app x level combination ----------------


@pytest.mark.parametrize("app", APPS)
@pytest.mark.parametrize("level", LEVELS)
def test_every_app_and_level(client, app, level):
    response = post(client, app=app, access_level=level)
    if level == "admin" and app not in ADMIN_ALLOWED_APPS:
        assert response.status_code == 422
        return
    assert response.status_code == 201
    data = response.json()
    assert (data["status"], data["required_role"]) == expected_route(app, level)


# ---------------- randomized dummy data ----------------


def random_request(rng: random.Random) -> dict:
    app = rng.choice(APPS)
    level = rng.choice(["admin"] if app == "admin_portal" else LEVELS)
    if level == "admin" and app not in ADMIN_ALLOWED_APPS:
        level = "write"
    max_days = MAX_ADMIN_DAYS if level == "admin" else 365
    words = rng.choices(["access", "project", "release", "audit", "on call", "migration", "customer", "report"], k=6)
    return {
        "app": app,
        "access_level": level,
        "justification": "Need it for " + " ".join(words),
        "duration_days": rng.randint(1, max_days),
    }


def test_random_valid_requests_follow_the_policy(client):
    rng = random.Random(2026)
    users = [ALICE, MAYA, IVAN]
    for _ in range(150):
        data = random_request(rng)
        response = client.post("/requests", json=data, headers=rng.choice(users))
        assert response.status_code == 201, (data, response.text)
        created = response.json()
        assert (created["status"], created["required_role"]) == expected_route(data["app"], data["access_level"])
    assert len(client.get("/requests", headers=MAYA).json()) == 150


def test_random_decisions_keep_audit_trail_consistent(client):
    rng = random.Random(7)
    approvers = {"manager": [MAYA, IVAN], "it_admin": [IVAN]}
    ids = [client.post("/requests", json=random_request(rng), headers=ALICE).json()["id"] for _ in range(60)]
    for request_id in ids:
        req = client.get(f"/requests/{request_id}", headers=ALICE).json()
        if req["status"] == "pending":
            decision = rng.choice(["approve", "reject"])
            response = client.post(
                f"/requests/{request_id}/decision",
                json={"decision": decision, "comment": f"random {decision} decision"},
                headers=rng.choice(approvers[req["required_role"]]),
            )
            assert response.status_code == 200, response.text
            assert response.json()["status"] == ("approved" if decision == "approve" else "rejected")

        events = client.get(f"/requests/{request_id}/audit", headers=ALICE).json()
        assert events[0]["action"] == "created"
        assert len(events) == 2  # created, then exactly one approval/rejection (automatic or human)
        assert events[1]["action"] in {"auto_approved", "approved", "rejected"}

    pending = client.get("/requests?status=pending", headers=MAYA).json()
    assert pending == []


def test_random_garbage_never_crashes_the_server(client):
    rng = random.Random(99)
    junk_values = [None, "", " ", "🚀", -5, 0, 3.14, True, [], {}, "x" * 2000, "<script>alert(1)</script>"]
    for _ in range(200):
        data = {key: rng.choice(junk_values) for key in ("app", "access_level", "justification", "duration_days")}
        response = client.post("/requests", json=data, headers=ALICE)
        assert response.status_code in (201, 422), (data, response.status_code)
