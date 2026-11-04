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


class FileSecretProvider:
    def __init__(self, root: str | Path = "/run/secrets"):
        self.root = Path(root)

    def get(self, name: str) -> str:
        if ".." in name or name.startswith("."): raise SecretNotFound(name)
        p = self.root / name.replace("/", "__")       # flat file names; '/' in logical names is mapped, never a path
        if not p.is_file(): raise SecretNotFound(name)
        return p.read_text().strip()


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


def provider_from_env(env=os.environ) -> SecretProvider:
    kind = env.get("SECRET_PROVIDER", "file")
    if kind == "aws": return AwsSecretsManagerProvider(env.get("AWS_REGION", "us-east-1"))
    if kind == "file": return FileSecretProvider(env.get("SECRETS_DIR", "/run/secrets"))
    raise ValueError(f"unknown SECRET_PROVIDER {kind}")


def tenant_secret_name(tenant_id: str, purpose: str) -> str:
    """Per-tenant secrets live under their own prefix, each encrypted with that tenant's KMS key (see IaC)."""
    return f"remediation/tenants/{tenant_id}/{purpose}"
