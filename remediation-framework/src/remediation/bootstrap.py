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
from .metering import is_prod
from .secrets import SecretNotFound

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
    ledger, entitlements = build_metering(db, secrets, env)
    svc = Service(db, Queue(db), store, MirrorMetaClient(reg_url), reg_url, kb, llm, scm,
                  workspace_root=env.get("WORKSPACE_ROOT"), ledger=ledger, entitlements=entitlements)
    # the storage ports (accounts, sessions, usage routes, entitlements, billing); None when unmetered
    svc.storage = entitlements.store if entitlements is not None else None
    from .billing import build_provider
    from .billing.service import BillingService
    provider = build_provider(env, secrets, db)       # placeholder is refused in prod; unset means payments off
    svc.billing = BillingService(svc.storage, provider)
    if entitlements is not None: entitlements.payments_enabled = provider.name != "none"
    return svc, secrets


def build_store(db, salt: bytes, env=os.environ):
    """The storage ports for the running service. REMEDIATION_STORE selects the backend; only `postgres` (the
    default) is accepted until Task 39 moves Service, the worker and MCP onto the ports: with an item backend the
    usage routes and Entitlements would read a different ledger from the one Service.submit / open_pr charge."""
    from .accounts.sessions import DEFAULT_TTL_SECONDS
    from .billing import ConfigError
    from .store.factory import open_store
    backend = env.get("REMEDIATION_STORE") or "postgres"
    if backend != "postgres":
        raise ConfigError(f"REMEDIATION_STORE={backend!r} is not supported by the running service until Task 39 "
                          "(Service, worker and MCP still use Postgres); use postgres")
    return open_store("postgres", db=db, salt=salt,
                      session_ttl=int(env.get("SESSION_TTL_SECONDS", DEFAULT_TTL_SECONDS)))


def build_metering(db, secrets, env=os.environ):
    """Ledger (Service's, Postgres until Task 39) + Entitlements over the storage ports, keyed by the identity salt
    from the secret store. Outside prod a missing salt means "unmetered"; in prod it is a startup error."""
    from .metering.entitlements import Entitlements
    from .metering.ledger import Ledger
    try:
        salt = secrets.get(env.get("ACCOUNT_SALT_SECRET", "account_identity_salt")).encode()
    except SecretNotFound:
        if is_prod(env): raise
        return None, None
    return Ledger(db, salt), Entitlements(build_store(db, salt, env))


def build_validator(env=os.environ) -> TokenValidator:
    return TokenValidator(env["OIDC_ISSUER"], env["OAUTH_AUDIENCE"], jwks_uri=env["OIDC_JWKS_URI"], tenant_claim=env.get("OIDC_TENANT_CLAIM", "tenant_id"),
                          account_claim=env.get("OIDC_ACCOUNT_CLAIM", "account_id"))


def build_browser_auth(db, secrets, env=os.environ, store=None, metered=False):
    """Browser login (OIDC code flow + sessions), enabled only when OIDC_CLIENT_ID is set. The login-state cookie key
    and the identity-hash salt come from the secret store by name; the client secret is optional (public client).
    `store` is the service's storage ports (built here from the salt when the service runs unmetered)."""
    if not env.get("OIDC_CLIENT_ID"):
        return None
    import hashlib
    import httpx
    from .api.auth_routes import BrowserAuth, OIDCClient, cookie_secure_from_env
    issuer = env["OIDC_ISSUER"]
    secret_name = env.get("OIDC_CLIENT_SECRET_NAME")
    oidc = OIDCClient(issuer=issuer, client_id=env["OIDC_CLIENT_ID"], authorize_url=env["OIDC_AUTHORIZE_URL"],
                      token_url=env["OIDC_TOKEN_URL"],
                      redirect_uri=env.get("OIDC_REDIRECT_URI", env["PUBLIC_URL"].rstrip("/") + "/auth/callback"),
                      http=httpx.Client(timeout=10), jwks_uri=env["OIDC_JWKS_URI"],
                      client_secret=secrets.get(secret_name) if secret_name else None)
    state_key = hashlib.sha256(secrets.get(env.get("SESSION_STATE_KEY_SECRET", "session_state_key")).encode()).digest()
    if store is None:
        store = build_store(db, secrets.get(env.get("ACCOUNT_SALT_SECRET", "account_identity_salt")).encode(), env)
    return BrowserAuth(oidc=oidc, store=store, state_key=state_key, cookie_secure=cookie_secure_from_env(env),
                       metered=metered)


def api_app():
    from .api.app import create_app
    from .obs import setup_logging
    setup_logging(os.environ.get("LOG_LEVEL", "INFO"))
    svc, secrets = build_service()
    browser = build_browser_auth(svc.db, secrets, store=svc.storage, metered=svc.storage is not None)
    return create_app(svc, build_validator(), os.environ["PUBLIC_URL"], secrets, browser_auth=browser, store=svc.storage)


def mcp_app():
    from .mcp.server import TOOLS, create_app, http_userinfo
    from .obs import setup_logging
    setup_logging(os.environ.get("LOG_LEVEL", "INFO"))
    svc, _ = build_service()
    # The web login's AccountStore (same identity salt): plain OIDC tokens (sub+email, no account/tenant claims) resolve
    # to the same account as a browser sign-in. Unmetered dev (no salt) leaves it off: such tokens are refused.
    from .accounts.store import AccountStore      # MCP moves onto the ports in Task 39
    accounts = AccountStore(svc.db, svc.storage.salt) if svc.storage is not None else None
    # MCP_RESOURCE_SCOPE (e.g. Cognito "<MCP_AUDIENCE>/invoke"): an access token with no `aud` is accepted when it carries
    # this scope, and is granted the MCP tool scopes (org role still gates actions). Unset = literal `aud` only.
    # OIDC_USERINFO_URL: where to fetch the email for such tokens (they have `sub` but no `email`).
    resource_scope = os.environ.get("MCP_RESOURCE_SCOPE") or None
    v = TokenValidator(os.environ["OIDC_ISSUER"], os.environ["MCP_AUDIENCE"], jwks_uri=os.environ["OIDC_JWKS_URI"],
                       account_claim=os.environ.get("OIDC_ACCOUNT_CLAIM", "account_id"), require_tenant=accounts is None,
                       audience_scope=resource_scope,
                       audience_scope_grants={t["scope"] for t in TOOLS.values()} if resource_scope else ())
    ui = os.environ.get("OIDC_USERINFO_URL")
    return create_app(svc, v, os.environ["MCP_PUBLIC_URL"], accounts=accounts, userinfo=http_userinfo(ui) if ui else None)


def worker_main():
    from .worker import Worker
    from .obs import setup_logging
    setup_logging(os.environ.get("LOG_LEVEL", "INFO"))
    svc, _ = build_service()
    Worker(svc, lease_seconds=int(os.environ.get("LEASE_SECONDS", "300"))).run_forever()


if __name__ == "__main__":
    worker_main()
