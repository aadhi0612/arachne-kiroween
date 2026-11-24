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
        refresh = getattr(self.svc, "clone_refresh", None)
        if refresh: refresh(str(tenant), project)       # renew an expiring GitLab/Bitbucket sign-in first
        try:
            tok = store.get(scm_secret_name(str(tenant), str(project["id"])))
        except SecretNotFound:
            return None
        except Exception as e:                       # store outage, throttling: transient, never the token in the message
            raise CloneCredentialUnavailable(f"secret store error ({type(e).__name__})") from None
        return tok if isinstance(tok, str) and tok else None


def default_provider(svc) -> DefaultCloneCredentials:
    return DefaultCloneCredentials(svc)


class JobScopedCredentials:
    """Inside a CodeBuild fix job: ONE secret, read with temporary credentials the dispatcher minted for this job (an
    assumed role narrowed by a session policy to that secret's ARN, 15 minutes). The build role itself can read no
    tenant secret. `client` is a secretsmanager client built from those credentials."""

    def __init__(self, secret_name: str, client):
        self.name, self.client = secret_name, client

    def __repr__(self): return "JobScopedCredentials()"

    def token(self, tenant: str, project: dict) -> str | None:
        from .service import CloneCredentialUnavailable
        if scm_secret_name(str(tenant), str(project["id"])) != self.name:
            return None                                   # only the job's own connection, never another's
        try:
            tok = self.client.get_secret_value(SecretId=self.name)["SecretString"]
        except Exception as e:
            raise CloneCredentialUnavailable(f"clone credential read failed ({type(e).__name__})") from None
        return tok if isinstance(tok, str) and tok else None


def job_scoped_from_env(env) -> JobScopedCredentials | None:
    """Build the provider from CLONE_SECRET_NAME + CLONE_AWS_* and REMOVE them from `env` (mapping), so no later
    subprocess inherits them. None when the job has no private clone."""
    name = env.get("CLONE_SECRET_NAME")
    if not name: return None
    keys = [env.pop(k, None) if hasattr(env, "pop") else env.get(k) for k in
            ("CLONE_AWS_ACCESS_KEY_ID", "CLONE_AWS_SECRET_ACCESS_KEY", "CLONE_AWS_SESSION_TOKEN")]
    env.pop("CLONE_SECRET_NAME", None)
    if not all(keys): return None
    import boto3
    c = boto3.client("secretsmanager", region_name=env.get("AWS_REGION") or env.get("AWS_DEFAULT_REGION") or "us-east-1",
                     aws_access_key_id=keys[0], aws_secret_access_key=keys[1], aws_session_token=keys[2])
    return JobScopedCredentials(name, c)
