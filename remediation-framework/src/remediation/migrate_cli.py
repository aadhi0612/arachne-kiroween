"""python -m remediation.migrate_cli : run alembic migrations as the owner role (URL from the secret store)."""
import os
from .db import migrate
from .secrets import provider_from_env

if __name__ == "__main__":
    migrate(provider_from_env().get(os.environ.get("OWNER_URL_SECRET", "database_owner_url")))
    print("migrated")
