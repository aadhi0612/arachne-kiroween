"""Composition root: build the service from settings. Secrets are fetched from the secret store by NAME.

REMEDIATION_STORE (postgres by default; see store.factory.open_store_from_env) picks the ONE storage backend everything shares: Service
(jobs, projects, findings, approvals, settles), the worker, MCP, Entitlements, the usage and billing routes and
browser sessions all bind the same Store, so the ledger the routes read is the ledger Service charges."""
from __future__ import annotations
import os
import tempfile
from pathlib import Path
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


def identity_salt(secrets, env=os.environ) -> tuple[bytes, bool]:
    """(salt, metered). The identity-hash salt from the secret store. Missing, it is a startup error in prod, and in
    every profile when browser login is configured (OIDC_CLIENT_ID): sign-ins store identity and email hashes made
    with it, so a salt that changed on restart would sign the same person up again as a new account. Otherwise
    (outside prod, no login) a missing salt means "unmetered", and a throwaway per-process salt keeps the store usable:
    no sign-in can write a hash with it."""
    name = env.get("ACCOUNT_SALT_SECRET", "account_identity_salt")
    try:
        return secrets.get(name).encode(), True
    except SecretNotFound:
        if is_prod(env): raise
        if env.get("OIDC_CLIENT_ID"):
            from .billing import ConfigError
            raise ConfigError(f"browser login (OIDC_CLIENT_ID) needs the identity salt secret {name!r}: without a "
                              "stable salt every restart would create a new account for a returning person") from None
        return os.urandom(32), False


def build_store(secrets, salt: bytes, env=os.environ):
    """The running service's Store (store.factory.open_store_from_env): postgres reads its URL from the secret store
    (DATABASE_URL_SECRET), and only that backend does. The in-memory store is per process and lost on restart (the
    API, worker and MCP would each hold their own ledger and queue), so prod refuses it."""
    from .store.factory import open_store_from_env
    if (env.get("REMEDIATION_STORE") or "postgres") == "memory" and is_prod(env):
        from .billing import ConfigError
        raise ConfigError("REMEDIATION_STORE=memory is not allowed when PROFILE=prod (per process, not durable)")
    return open_store_from_env(env, salt=salt,
                               database_url=lambda: secrets.get(env.get("DATABASE_URL_SECRET", "database_url")))


def build_service(env=os.environ) -> Service:
    """The Service over the backend REMEDIATION_STORE selects (its secret provider is `svc.secrets`)."""
    from .metering.entitlements import Entitlements
    secrets = provider_from_env(env)
    salt, metered = identity_salt(secrets, env)
    store = build_store(secrets, salt, env)
    kb = Path(env.get("KB_ROOT", ROOT / "enterprise-security-kb"))
    providers = []
    if env.get("OSV_LIVE") == "1":
        from .vulndb.providers import OSVLiveProvider
        providers.append(OSVLiveProvider())
    vulns = VulnStore.load(kb, providers, synced_dir=Path(env["SYNC_DATA_DIR"]) if env.get("SYNC_DATA_DIR") else None)
    from .vulndb.feed import feed_from_env
    if (feed := feed_from_env(env)) is not None:      # ADVISORY_BUCKET: the daily synced feed on top of the bundled set
        vulns.attach_feed(feed)
    reg_url = env.get("REGISTRY_URL", "http://mirror:4873")
    registry = MirrorMetaClient(reg_url)
    if env.get("REGISTRY_MODE") == "public":   # serverless: there is no mirror host, read the public registries directly
        from .codebuild_job import public_registries
        from .registry import MultiRegistry
        registry, reg_url = MultiRegistry(), public_registries()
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
    entitlements = Entitlements(store) if metered else None
    svc = Service(store, vulns, registry, reg_url, kb, llm, scm, secrets=secrets,
                  workspace_root=env.get("WORKSPACE_ROOT"), blobs=getattr(store, "blobs", None), entitlements=entitlements)
    # repository-connection tokens (write-only, remediation/tenants/<t>/scm/<id>): the same provider, when it can write
    svc.secret_store = secrets if hasattr(secrets, "put") and hasattr(secrets, "delete") else None
    if env.get("CLONE_REFRESH") == "1" and svc.secret_store is not None and env.get("PUBLIC_URL"):
        from .clone_refresh import make_refresher       # renew an expiring GitLab/Bitbucket sign-in before a private clone
        svc.clone_refresh = make_refresher(svc, env, env["PUBLIC_URL"])
    from .billing import build_provider
    from .billing.service import BillingService
    provider = build_provider(env, secrets, _db(store))   # placeholder is refused in prod; unset means payments off
    svc.billing = BillingService(store if metered else None, provider)
    if entitlements is not None: entitlements.payments_enabled = provider.name != "none"
    return svc


def _db(store):
    """The Postgres Database under the store (None on the item backends): the placeholder provider's usage reports
    and the worker's sync lock have no port yet and exist on Postgres only."""
    return getattr(store, "db", None)


def build_pats(store):
    """MCP personal access tokens over the storage port: the same on every backend (REMEDIATION_STORE)."""
    from .accounts.pats import PatAccess
    return PatAccess(store)


def build_validator(env=os.environ) -> TokenValidator:
    return TokenValidator(env["OIDC_ISSUER"], env["OAUTH_AUDIENCE"], jwks_uri=env["OIDC_JWKS_URI"], tenant_claim=env.get("OIDC_TENANT_CLAIM", "tenant_id"),
                          account_claim=env.get("OIDC_ACCOUNT_CLAIM", "account_id"))


def build_browser_auth(store, secrets, env=os.environ, metered=False):
    """Browser login (OIDC code flow + sessions), enabled only when OIDC_CLIENT_ID is set. The login-state cookie key
    comes from the secret store by name; the client secret is optional (public client). `store` is the service's
    Store (the identity-hash salt is already in it)."""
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
    verify = (env.get("OIDC_VERIFY_URL") or "").strip()     # e.g. the Cognito managed-login confirm/resend page
    return BrowserAuth(oidc=oidc, store=store, state_key=state_key, cookie_secure=cookie_secure_from_env(env),
                       metered=metered, verify_url=verify if verify.startswith("https://") else None)


def api_app(svc: Service | None = None):
    """The Workbench app. `svc` lets one process share a Service (one store, one cold start) with mcp_app (Lambda)."""
    from .api.app import create_app
    from .obs import setup_logging
    setup_logging(os.environ.get("LOG_LEVEL", "INFO"))
    svc = build_service() if svc is None else svc
    browser = build_browser_auth(svc.storage, svc.secrets, metered=svc.metered)
    return create_app(svc, build_validator(), os.environ["PUBLIC_URL"], svc.secrets, browser_auth=browser,
                      store=svc.storage if svc.metered else None, pats=build_pats(svc.storage))


def mcp_app(svc: Service | None = None):
    from .mcp.server import TOOLS, create_app, http_userinfo
    from .obs import setup_logging
    from .store.scopes import PreAuthScope
    setup_logging(os.environ.get("LOG_LEVEL", "INFO"))
    svc = build_service() if svc is None else svc
    # The web login's accounts (same store, same identity salt): plain OIDC tokens (sub+email, no account/tenant claims)
    # resolve to the same account as a browser sign-in. Unmetered dev (no salt) leaves it off: such tokens are refused.
    accounts = svc.storage.bind(PreAuthScope()).accounts if svc.metered else None
    # MCP_RESOURCE_SCOPE (e.g. Cognito "<MCP_AUDIENCE>/invoke"): an access token with no `aud` is accepted when it carries
    # this scope, and is granted the MCP tool scopes (org role still gates actions). Unset = literal `aud` only.
    # OIDC_USERINFO_URL: where to fetch the email for such tokens (they have `sub` but no `email`).
    resource_scope = os.environ.get("MCP_RESOURCE_SCOPE") or None
    v = TokenValidator(os.environ["OIDC_ISSUER"], os.environ["MCP_AUDIENCE"], jwks_uri=os.environ["OIDC_JWKS_URI"],
                       account_claim=os.environ.get("OIDC_ACCOUNT_CLAIM", "account_id"), require_tenant=accounts is None,
                       audience_scope=resource_scope,
                       audience_scope_grants={t["scope"] for t in TOOLS.values()} if resource_scope else ())
    ui = os.environ.get("OIDC_USERINFO_URL")
    return create_app(svc, v, os.environ["MCP_PUBLIC_URL"], accounts=accounts, userinfo=http_userinfo(ui) if ui else None,
                      pats=build_pats(svc.storage))


def worker_main():
    from .worker import Worker
    from .obs import setup_logging
    setup_logging(os.environ.get("LOG_LEVEL", "INFO"))
    Worker(build_service(), lease_seconds=int(os.environ.get("LEASE_SECONDS", "300"))).run_forever()


if __name__ == "__main__":
    worker_main()
