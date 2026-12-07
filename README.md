# IT Access Request API

An internal tool where employees request access to company apps (Teams, VPN, GitHub, an admin portal and so on). A policy decides whether a request is approved automatically, needs a manager, or needs an IT admin. Every step is recorded in an audit trail.

Built with **FastAPI**, **Pydantic** and **SQLite**, with simulated single sign on and role based access control.

![tests](https://github.com/Tanishq251/it-access-request-api/actions/workflows/tests.yml/badge.svg)

## What it shows

| Area | How |
| --- | --- |
| Data validation | Pydantic models clean input, reject unknown fields, and enforce business rules (admin access only on some apps, and for at most 30 days) |
| Authentication | Bearer tokens; a missing or unknown token gets **401** |
| Authorization | Roles (`employee`, `manager`, `it_admin`); the wrong role gets **403** |
| Least privilege | Low risk read access is automatic; admin access needs an IT admin and is time limited |
| Separation of duties | Nobody can approve their own request |
| Safe concurrency | Two approvers clicking at once: only the first decision counts, the second gets **409** |
| Audit trail | Who created, approved or rejected each request, when, and why |
| Testing | 125 tests: unit tests for rules and policy, end to end tests through HTTP, edge cases and seeded random data |

## How a request flows

```mermaid
flowchart LR
    A[Employee submits request] --> B{Policy}
    B -- read access to Teams, Outlook, SharePoint --> C[Approved automatically]
    B -- other access --> D[Pending: manager]
    B -- admin level or admin portal --> E[Pending: IT admin]
    D --> F{Approver decides}
    E --> F
    F -- approve --> G[Approved]
    F -- reject --> H[Rejected]
    C & G & H --> I[(Audit trail)]
```

## Project structure

```text
app/
  config.py     business constants (apps, risk levels, limits)
  models.py     Pydantic models and validation rules
  policy.py     who must approve what, and who may decide
  auth.py       simulated SSO: tokens -> users and roles (401 / 403)
  database.py   SQLite repository, audit trail
  main.py       FastAPI endpoints
tests/
  test_models_and_policy.py   unit tests
  test_api.py                 end to end tests through HTTP
  test_edge_cases.py          boundaries, bad input, auth corner cases, seeded random data
scripts/
  seed_demo_data.py           fill the local database with random dummy requests
```

The layers are kept apart on purpose: `policy.py` has no web code and `main.py` has no SQL, so each part can be read and tested on its own.

## Run it

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt

uvicorn app.main:create_app --factory --reload
```

Open **http://127.0.0.1:8000/docs** for interactive API documentation (http://127.0.0.1:8000 redirects there). Click **Authorize** and enter one of the demo tokens.

To start with some data, fill the database with random dummy requests first:

```bash
python scripts/seed_demo_data.py --count 40          # add 40 random requests
python scripts/seed_demo_data.py --reset --seed 1    # start over, same data every time
```

### Demo users

| Token | User | Roles |
| --- | --- | --- |
| `demo-token-alice` | alice@example.com | employee |
| `demo-token-maya` | maya@example.com | employee, manager |
| `demo-token-ivan` | ivan@example.com | employee, IT admin |

These tokens are fake and exist only for local testing.

### Try it with curl

```bash
# 401: no token
curl -i http://127.0.0.1:8000/me

# Alice asks for VPN write access -> pending, needs a manager
curl -X POST http://127.0.0.1:8000/requests \
  -H "Authorization: Bearer demo-token-alice" -H "Content-Type: application/json" \
  -d '{"app": "vpn", "access_level": "write", "justification": "Need VPN to reach the ticketing system from home", "duration_days": 60}'

# Maya (manager) approves it
curl -X POST http://127.0.0.1:8000/requests/1/decision \
  -H "Authorization: Bearer demo-token-maya" -H "Content-Type: application/json" \
  -d '{"decision": "approve", "comment": "Needed for on call work"}'

# The audit trail
curl http://127.0.0.1:8000/requests/1/audit -H "Authorization: Bearer demo-token-alice"
```

## Endpoints

| Method | Path | Who | Purpose |
| --- | --- | --- | --- |
| GET | `/health` | anyone | liveness check |
| GET | `/me` | signed in | current user and roles |
| POST | `/requests` | signed in | submit a request |
| GET | `/requests?status=pending&mine=true` | signed in | employees: own requests; approvers: all |
| GET | `/requests/{id}` | owner or approver | one request |
| POST | `/requests/{id}/decision` | manager or IT admin | approve or reject with a comment |
| GET | `/requests/{id}/audit` | owner or approver | history of the request |

## Run the tests

```bash
pytest -v
ruff check .
```

Each test gets its own temporary database, so tests never affect each other or your local data.

`tests/test_edge_cases.py` covers boundary values (justification 19/20/500/501 characters, duration 0/1/365/366 days, admin 30/31 days), odd but valid input (spacing, upper case, unicode, SQL injection text), malformed JSON, bad auth headers, every app and access level combination, and randomized requests and decisions. The random tests use a fixed seed, so a failure always reproduces.

## Run with Docker

```bash
docker build -t it-access-request-api .
docker run -p 8000:8000 it-access-request-api
```

## Design decisions

- **Requester comes from the token, never from the request body.** Otherwise anyone could submit requests in someone else's name. The model forbids extra fields, so trying it is rejected with 422.
- **Validation rules live in the Pydantic models; approval rules live in `policy.py`.** Data shape and business policy change for different reasons, so they are kept apart.
- **The policy checks the most privileged case first.** Admin access is matched before low risk access, so a risky request can never fall into the automatic path by mistake.
- **A decision needs a comment.** The audit trail should always explain why.
- **The `UPDATE ... WHERE status = 'pending'` pattern** makes approvals safe when two people act at the same moment.
- **`create_app()` factory.** Tests build an app with a temporary database; production uses the default path.

## From demo to production

The token check in `auth.py` is the only part that is simulated. In a real company deployment:

1. Users sign in through the company identity provider (for example **Microsoft Entra ID** with **OpenID Connect**).
2. The API receives a signed **JWT** and verifies its signature, issuer, audience and expiry.
3. Roles come from the token's claims or group membership instead of the demo dictionary.
4. Approved requests could be applied automatically through **Microsoft Graph** (for example, adding the user to a security group), and access could be removed when `duration_days` runs out.

SQLite would typically be replaced by PostgreSQL for multiple users.
