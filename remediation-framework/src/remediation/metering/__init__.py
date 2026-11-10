"""Usage metering: per-person monthly allowance ledger client."""
from __future__ import annotations
import os
import sys

NON_PROD_PROFILES = frozenset({"dev", "testbed", "test"})


def profile(env=None) -> str:
    """Deployment profile from PROFILE; defaults to "test" under pytest and "prod" everywhere else."""
    env = os.environ if env is None else env
    return env.get("PROFILE") or ("test" if "pytest" in sys.modules else "prod")


def is_prod(env=None) -> bool:
    return profile(env) not in NON_PROD_PROFILES
