"""SQLite storage for requests and their audit trail, using only the standard library."""

import sqlite3
from contextlib import closing
from datetime import UTC, datetime

from app.models import AccessRequest, AccessRequestCreate, AuditEvent, Status
from app.policy import AlreadyDecided, PolicyResult

SCHEMA = """
CREATE TABLE IF NOT EXISTS requests (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    requester_email  TEXT NOT NULL,
    app              TEXT NOT NULL,
    access_level     TEXT NOT NULL,
    justification    TEXT NOT NULL,
    duration_days    INTEGER NOT NULL,
    status           TEXT NOT NULL,
    required_role    TEXT,
    policy_reason    TEXT NOT NULL,
    decided_by       TEXT,
    decision_comment TEXT,
    created_at       TEXT NOT NULL,
    decided_at       TEXT
);
CREATE TABLE IF NOT EXISTS audit_events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id INTEGER NOT NULL REFERENCES requests(id),
    actor      TEXT NOT NULL,
    action     TEXT NOT NULL,
    detail     TEXT NOT NULL,
    at         TEXT NOT NULL
);
"""


def _now() -> str:
    return datetime.now(UTC).isoformat()


class Repository:
    """All database access goes through this class, so the web layer never writes SQL."""

    def __init__(self, path: str) -> None:
        self.path = path
        with closing(self._connect()) as conn:
            conn.executescript(SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row  # rows behave like dicts
        return conn

    # ---------------- requests ----------------

    def create_request(self, requester: str, data: AccessRequestCreate, policy: PolicyResult) -> AccessRequest:
        status: Status = "approved" if policy.auto_approve else "pending"
        now = _now()
        with closing(self._connect()) as conn, conn:  # second "conn" = commit or roll back
            cursor = conn.execute(
                """INSERT INTO requests (requester_email, app, access_level, justification,
                       duration_days, status, required_role, policy_reason, created_at,
                       decided_by, decided_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    requester,
                    data.app,
                    data.access_level,
                    data.justification,
                    data.duration_days,
                    status,
                    policy.required_role,
                    policy.reason,
                    now,
                    "policy" if policy.auto_approve else None,
                    now if policy.auto_approve else None,
                ),
            )
            request_id = cursor.lastrowid
            self._audit(conn, request_id, requester, "created", f"{data.access_level} on {data.app}")
            if policy.auto_approve:
                self._audit(conn, request_id, "policy", "auto_approved", policy.reason)
        return self.get_request(request_id)

    def get_request(self, request_id: int) -> AccessRequest | None:
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT * FROM requests WHERE id = ?", (request_id,)).fetchone()
        return AccessRequest.model_validate(dict(row)) if row else None

    def list_requests(self, requester: str | None = None, status: Status | None = None) -> list[AccessRequest]:
        query, params = "SELECT * FROM requests WHERE 1 = 1", []
        if requester is not None:
            query += " AND requester_email = ?"
            params.append(requester)
        if status is not None:
            query += " AND status = ?"
            params.append(status)
        query += " ORDER BY id DESC"
        with closing(self._connect()) as conn:
            rows = conn.execute(query, params).fetchall()
        return [AccessRequest.model_validate(dict(row)) for row in rows]

    def decide(self, request_id: int, approve: bool, decided_by: str, comment: str) -> AccessRequest:
        new_status: Status = "approved" if approve else "rejected"
        with closing(self._connect()) as conn, conn:
            # "AND status = 'pending'" makes this safe if two approvers click at the same time:
            # only the first update changes a row.
            cursor = conn.execute(
                """UPDATE requests
                   SET status = ?, decided_by = ?, decision_comment = ?, decided_at = ?
                   WHERE id = ? AND status = 'pending'""",
                (new_status, decided_by, comment, _now(), request_id),
            )
            if cursor.rowcount == 0:
                raise AlreadyDecided(f"request {request_id} is no longer pending")
            self._audit(conn, request_id, decided_by, new_status, comment)
        return self.get_request(request_id)

    # ---------------- audit ----------------

    def audit_events(self, request_id: int) -> list[AuditEvent]:
        with closing(self._connect()) as conn:
            rows = conn.execute("SELECT * FROM audit_events WHERE request_id = ? ORDER BY id", (request_id,)).fetchall()
        return [AuditEvent.model_validate(dict(row)) for row in rows]

    @staticmethod
    def _audit(conn: sqlite3.Connection, request_id: int, actor: str, action: str, detail: str) -> None:
        conn.execute(
            "INSERT INTO audit_events (request_id, actor, action, detail, at) VALUES (?, ?, ?, ?, ?)",
            (request_id, actor, action, detail, _now()),
        )
