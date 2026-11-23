"""Secrets only come from a secret store, never from source and never from plain env vars.

Providers: AWS Secrets Manager (production), file-mounted secrets (docker/k8s secrets, `/run/secrets/<name>`).
Env vars may only carry the *name/path* of a secret (`*_SECRET_NAME`, `*_SECRET_FILE`), not its value.
"""
from __future__ import annotations
import os
from pathlib import Path
from typing import Protocol


class SecretNotFound(KeyError):
    pass


class SecretProvider(Protocol):
    def get(self, name: str) -> str: ...


class SecretWriter(Protocol):
    """Write side (connection tokens only): put creates or replaces, delete removes immediately (idempotent)."""
    def put(self, name: str, value: str, tags: dict | None = None) -> None: ...
    def delete(self, name: str) -> None: ...


class MemorySecretStore:
    """Process-local secret store for dev and tests (never used in prod: build_service wires the real provider)."""
    def __init__(self):
        self._d: dict[str, str] = {}

    def get(self, name: str) -> str:
        if name not in self._d: raise SecretNotFound(name)
        return self._d[name]

    def put(self, name: str, value: str, tags: dict | None = None) -> None:
        self._d[name] = value

    def delete(self, name: str) -> None:
        self._d.pop(name, None)

    def __repr__(self):                        # never print values
        return f"MemorySecretStore({len(self._d)} secrets)"


class FileSecretProvider:
    def __init__(self, root: str | Path = "/run/secrets"):
        self.root = Path(root)

    def get(self, name: str) -> str:
        if ".." in name or name.startswith("."): raise SecretNotFound(name)
        p = self.root / name.replace("/", "__")       # flat file names; '/' in logical names is mapped, never a path
        if not p.is_file(): raise SecretNotFound(name)
        return p.read_text().strip()

    def _path(self, name: str) -> Path:
        if ".." in name or name.startswith("."): raise SecretNotFound(name)
        return self.root / name.replace("/", "__")

    def put(self, name: str, value: str, tags: dict | None = None) -> None:
        """Dev only (SECRET_PROVIDER=file): written 0600."""
        p = self._path(name); self.root.mkdir(parents=True, exist_ok=True)
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f: f.write(value)

    def delete(self, name: str) -> None:
        self._path(name).unlink(missing_ok=True)


class AwsSecretsManagerProvider:
    def __init__(self, region: str, client=None):
        import boto3
        self.c = client or boto3.client("secretsmanager", region_name=region)

    def get(self, name: str) -> str:
        try:
            return self.c.get_secret_value(SecretId=name)["SecretString"]
        except Exception as e:
            if type(e).__name__ == "ResourceNotFoundException": raise SecretNotFound(name)
            raise

    def put(self, name: str, value: str, tags: dict | None = None) -> None:
        """Replace the value, or create the secret (tagged) when it does not exist yet. Replace is tried FIRST so a
        caller that may only rotate existing secrets (the dispatcher: PutSecretValue, no CreateSecret) works.
        IAM: PutSecretValue (+ CreateSecret, TagResource to create) on the name's ARN only."""
        try:
            self.c.put_secret_value(SecretId=name, SecretString=value)
            return
        except Exception as e:
            if type(e).__name__ != "ResourceNotFoundException": raise
        try:
            self.c.create_secret(Name=name, SecretString=value,
                                 Tags=[{"Key": k, "Value": str(v)} for k, v in (tags or {}).items()])
        except Exception as e:
            if type(e).__name__ != "ResourceExistsException": raise
            self.c.put_secret_value(SecretId=name, SecretString=value)      # lost a create race

    def delete(self, name: str) -> None:
        """Immediate deletion (no recovery window): a disconnected repository's token must stop existing now."""
        try:
            self.c.delete_secret(SecretId=name, ForceDeleteWithoutRecovery=True)
        except Exception as e:
            if type(e).__name__ != "ResourceNotFoundException": raise


def provider_from_env(env=os.environ) -> SecretProvider:
    kind = env.get("SECRET_PROVIDER", "file")
    if kind == "aws": return AwsSecretsManagerProvider(env.get("AWS_REGION", "us-east-1"))
    if kind == "file": return FileSecretProvider(env.get("SECRETS_DIR", "/run/secrets"))
    raise ValueError(f"unknown SECRET_PROVIDER {kind}")


def scm_secret_name(tenant_id: str, connection_id: str) -> str:
    """A connection's token: `remediation/tenants/<tenant>/scm/<connection>`. Both ids come from the server (session
    tenant, project id), never from request text; the charset check keeps a crafted id from leaving the prefix."""
    import re
    for v in (tenant_id, connection_id):
        if not re.fullmatch(r"[A-Za-z0-9-]{1,64}", str(v)): raise ValueError("bad id for a secret name")
    return tenant_secret_name(str(tenant_id), f"scm/{connection_id}")


def tenant_secret_name(tenant_id: str, purpose: str) -> str:
    """Per-tenant secrets live under their own prefix, each encrypted with that tenant's KMS key (see IaC)."""
    return f"remediation/tenants/{tenant_id}/{purpose}"
