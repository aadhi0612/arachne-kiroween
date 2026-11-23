"""The clone-credential seam: where a private connection's clone gets its token.

`Service.clone_credential(tenant, project)` asks a provider for the token. The default reads the connection's own
secret (Secrets Manager, read at use time, for that one repository). A job-scoped provider (one secret, temporary
credentials) or a GitHub App installation-token provider replaces it by setting `Service.clone_credentials`, without
touching the clone itself. The token is returned to the caller and goes only into one git process's environment."""
from __future__ import annotations

from .secrets import SecretNotFound, scm_secret_name


class DefaultCloneCredentials:
    """The per-connection secret. None when the connection has none (the caller then refuses with PrivateNeedsToken)."""

    def __init__(self, svc):
        self.svc = svc

    def __repr__(self): return "DefaultCloneCredentials()"

    def token(self, tenant: str, project: dict) -> str | None:
        from .service import CloneCredentialUnavailable
        store = getattr(self.svc, "secret_store", None)
        if store is None:
            raise CloneCredentialUnavailable("token storage is not configured")
        try:
            tok = store.get(scm_secret_name(str(tenant), str(project["id"])))
        except SecretNotFound:
            return None
        except Exception as e:                       # store outage, throttling: transient, never the token in the message
            raise CloneCredentialUnavailable(f"secret store error ({type(e).__name__})") from None
        return tok if isinstance(tok, str) and tok else None


def default_provider(svc) -> DefaultCloneCredentials:
    return DefaultCloneCredentials(svc)
