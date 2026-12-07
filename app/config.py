"""Settings and business constants, kept in one place so a policy change is a one line edit."""

import os

COMPANY_DOMAIN = "@example.com"

# Every app the portal knows about.
APPS = ("teams", "outlook", "sharepoint", "vpn", "github", "admin_portal")

# Read access to these is low risk, so it is approved automatically.
LOW_RISK_APPS = frozenset({"teams", "outlook", "sharepoint"})

# Admin access is only possible on these apps.
ADMIN_ALLOWED_APPS = frozenset({"github", "admin_portal"})

# Privileged (admin) access must be time limited: least privilege.
MAX_ADMIN_DAYS = 30


def database_path() -> str:
    """SQLite file location; override with the ACCESS_DB_PATH environment variable."""
    return os.environ.get("ACCESS_DB_PATH", "access_requests.db")
