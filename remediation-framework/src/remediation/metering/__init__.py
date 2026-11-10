"""Usage metering: per-person monthly allowance ledger client."""
from __future__ import annotations
import os

NON_PROD_PROFILES = frozenset({"dev", "testbed", "test"})


def profile(env=None) -> str:
    """Deployment profile from PROFILE. Unset means prod: a non-prod profile must always be chosen explicitly."""
    env = os.environ if env is None else env
    return env.get("PROFILE") or "prod"


def is_prod(env=None) -> bool:
    return profile(env) not in NON_PROD_PROFILES
