"""Composition root: build the service from settings. Secrets are fetched from the secret store by NAME."""
from __future__ import annotations
import os
import tempfile
from pathlib import Path
from .db import Database
from .queue import Queue
from .service import Service
from .secrets import provider_from_env
from .vulndb.store import VulnStore
from .registry import MirrorMetaClient
from .agents.llm import MockLLM, AnthropicLLM, BedrockLLM
from .scm.github import GitHubAdapter
from .scm.local import LocalSCM
from .auth import TokenValidator

ROOT = Path(__file__).resolve().parents[3]


def build_service(env=os.environ):
    secrets = provider_from_env(env)
    db = Database(secrets.get(env.get("DATABASE_URL_SECRET", "database_url")))
    kb = Path(env.get("KB_ROOT", ROOT / "enterprise-security-kb"))
    providers = []
    if env.get("OSV_LIVE") == "1":
        from .vulndb.providers import OSVLiveProvider
        providers.append(OSVLiveProvider())
    store = VulnStore.load(kb, providers, synced_dir=Path(env["SYNC_DATA_DIR"]) if env.get("SYNC_DATA_DIR") else None)
    reg_url = env.get("REGISTRY_URL", "http://mirror:4873")
    llm_kind = env.get("LLM_PROVIDER", "mock")
    llm = {"mock": lambda: MockLLM(),
           "anthropic": lambda: AnthropicLLM(secrets.get("anthropic_api_key"), env["ANTHROPIC_MODEL"]),
           "bedrock": lambda: BedrockLLM(env["BEDROCK_MODEL_ID"], env.get("AWS_REGION", "us-east-1"))}[llm_kind]()
    if env.get("SCM", "local") == "github":
        from .scm.guard import GitHubGuard
        guard = GitHubGuard(env.get("GITHUB_ALLOWED_REPO", "aadhi0612/vulnerabilities"), dry_run=env.get("GITHUB_LIVE_WRITES") != "1")
        scm = GitHubAdapter(lambda: secrets.get("github_token"), guard)
    else:
        scm = LocalSCM(Path(env.get("LOCAL_SCM_DIR") or (Path(tempfile.gettempdir()) / "local-scm")))
    svc = Service(db, Queue(db), store, MirrorMetaClient(reg_url), reg_url, kb, llm, scm,
                  workspace_root=env.get("WORKSPACE_ROOT"))
    return svc, secrets


def build_validator(env=os.environ) -> TokenValidator:
    return TokenValidator(env["OIDC_ISSUER"], env["OAUTH_AUDIENCE"], jwks_uri=env["OIDC_JWKS_URI"], tenant_claim=env.get("OIDC_TENANT_CLAIM", "tenant_id"))


def api_app():
    from .api.app import create_app
    from .obs import setup_logging
    setup_logging(os.environ.get("LOG_LEVEL", "INFO"))
    svc, secrets = build_service()
    return create_app(svc, build_validator(), os.environ["PUBLIC_URL"], secrets)


def mcp_app():
    from .mcp.server import create_app
    from .obs import setup_logging
    setup_logging(os.environ.get("LOG_LEVEL", "INFO"))
    svc, _ = build_service()
    v = TokenValidator(os.environ["OIDC_ISSUER"], os.environ["MCP_AUDIENCE"], jwks_uri=os.environ["OIDC_JWKS_URI"])
    return create_app(svc, v, os.environ["MCP_PUBLIC_URL"])


def worker_main():
    from .worker import Worker
    from .obs import setup_logging
    setup_logging(os.environ.get("LOG_LEVEL", "INFO"))
    svc, _ = build_service()
    Worker(svc, lease_seconds=int(os.environ.get("LEASE_SECONDS", "300"))).run_forever()


if __name__ == "__main__":
    worker_main()
