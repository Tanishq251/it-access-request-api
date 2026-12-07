"""Fill the local database with random dummy requests, so the API has data to explore.

Usage:
    python scripts/seed_demo_data.py               # 40 requests into access_requests.db
    python scripts/seed_demo_data.py --count 200 --seed 1
    python scripts/seed_demo_data.py --reset       # empty the database first

Then start the server and open http://127.0.0.1:8000/docs.
Uses the same policy and database code as the API, so the data is always valid.
"""

import argparse
import os
import random
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import policy  # noqa: E402
from app.auth import DEMO_USERS  # noqa: E402
from app.config import ADMIN_ALLOWED_APPS, APPS, MAX_ADMIN_DAYS, database_path  # noqa: E402
from app.database import Repository  # noqa: E402
from app.models import AccessRequestCreate  # noqa: E402

REASONS = [
    "Need access to fix the production incident on call this week",
    "Joining the release team for the quarterly launch",
    "Preparing the customer audit report for finance",
    "Working on the data migration project with the platform team",
    "Reviewing pull requests for the new onboarding service",
    "Covering for a colleague who is on parental leave",
    "Setting up the shared workspace for the new interns",
]
COMMENTS = {
    True: ["Approved, matches the project plan", "Fine for the stated period", "OK, needed for on call"],
    False: ["Rejected, use the shared account instead", "Not needed for this role", "Please ask again with details"],
}


def random_request(rng: random.Random) -> AccessRequestCreate:
    app = rng.choice(APPS)
    level = rng.choices(["read", "write", "admin"], weights=[5, 4, 1])[0]
    if level == "admin" and app not in ADMIN_ALLOWED_APPS:
        level = "write"
    max_days = MAX_ADMIN_DAYS if level == "admin" else 365
    return AccessRequestCreate(
        app=app, access_level=level, justification=rng.choice(REASONS), duration_days=rng.randint(1, max_days)
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--count", type=int, default=40, help="how many requests to create (default 40)")
    parser.add_argument("--seed", type=int, default=None, help="random seed, for the same data every time")
    parser.add_argument("--db", default=database_path(), help="database file (default: access_requests.db)")
    parser.add_argument("--reset", action="store_true", help="delete the database file first")
    args = parser.parse_args()

    if args.reset and os.path.exists(args.db):
        os.remove(args.db)

    rng = random.Random(args.seed)
    repo = Repository(args.db)
    users = list(DEMO_USERS.values())
    statuses: Counter[str] = Counter()

    for _ in range(args.count):
        requester = rng.choice(users)
        data = random_request(rng)
        created = repo.create_request(requester.email, data, policy.evaluate(data))

        # Decide about two thirds of the pending ones, the rest stay pending.
        if created.status == "pending" and rng.random() < 0.66:
            approvers = [u for u in users if u.email != requester.email]
            rng.shuffle(approvers)
            for approver in approvers:
                try:
                    policy.check_can_decide(approver, created)
                except policy.DecisionNotAllowed:
                    continue
                approve = rng.random() < 0.7
                created = repo.decide(created.id, approve, approver.email, rng.choice(COMMENTS[approve]))
                break
        statuses[created.status] += 1

    summary = ", ".join(f"{n} {s}" for s, n in sorted(statuses.items()))
    print(f"Created {args.count} dummy requests in {args.db}: {summary}")


if __name__ == "__main__":
    main()
