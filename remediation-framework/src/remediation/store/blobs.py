"""BlobStore (spec 1.5 item size, 7 KMS): large objects (job results / evidence) kept outside the item store.

Refs are `s3://<bucket>/<key>`; tenant blobs live under `<tenant_id>/`. Every call takes the caller's `tenant_id`:
a tenant may only touch keys under `<tenant_id>/` (else ScopeViolation); None is system scope (any key). An empty or
`/`-containing tenant id is refused (ValueError), so it can never pass as system scope or widen the prefix. A ref to a
bucket other than the store's own is refused (ScopeViolation).

S3BlobStore writes with SSE-KMS under the evidence CMK and, for a tenant's blob, the encryption context
`{"tenant_id": t}` (S3 keeps it with the object; decrypt needs no context argument). The S3 client is passed in, so
this module never builds AWS credentials itself. That client must sign with SigV4 (`Config(signature_version="s3v4")`):
S3 refuses presigned GETs of SSE-KMS objects signed otherwise.
"""
from __future__ import annotations

import base64
import json
import threading
from typing import Protocol, runtime_checkable

from remediation.store.errors import ScopeViolation

MAX_PRESIGN_TTL_S = 3600


def evidence_key(tenant_id: str, job_id: str, attempt: int | None = None) -> str:
    """Where a job's full result (its evidence) is kept. With `attempt` (the job's attempt number, as the queue writes
    it) each attempt gets its own key, so a stalled worker of an earlier attempt can never overwrite the blob of the
    attempt that holds the job now."""
    return f"{tenant_id}/{job_id}.json" if attempt is None else f"{tenant_id}/{job_id}/{int(attempt)}.json"


@runtime_checkable
class BlobStore(Protocol):
    def put(self, key: str, data: bytes, *, tenant_id: str | None, content_type: str = "application/json") -> str: ...

    def get(self, ref: str, *, tenant_id: str | None) -> bytes: ...

    def delete(self, ref: str, *, tenant_id: str | None) -> None: ...

    def presign(self, ref: str, *, tenant_id: str, ttl_s: int = 300) -> str: ...


def _check_key(key: str, tenant_id: str | None) -> None:
    if not isinstance(key, str) or not key or key.startswith("/"):
        raise ValueError("blob key must be a non-empty relative string")
    if tenant_id is None:
        return
    if not isinstance(tenant_id, str) or not tenant_id or "/" in tenant_id:
        raise ValueError("tenant_id must be a non-empty string without '/' (None is system scope)")
    if not key.startswith(f"{tenant_id}/"):
        raise ScopeViolation("blob belongs to another tenant")


class _Refs:
    """Ref <-> key for one bucket, and the tenant check every call goes through."""

    def __init__(self, bucket: str):
        if not bucket or "/" in bucket:
            raise ValueError("bucket must be a non-empty name")
        self.bucket = bucket

    def _ref(self, key: str) -> str:
        return f"s3://{self.bucket}/{key}"

    def _key(self, ref: str, tenant_id: str | None) -> str:
        if not isinstance(ref, str) or not ref.startswith("s3://"):
            raise ValueError("blob ref must be s3://<bucket>/<key>")
        bucket, _, key = ref[len("s3://"):].partition("/")
        if bucket != self.bucket:
            raise ScopeViolation("blob ref names another bucket")
        _check_key(key, tenant_id)
        return key

    @staticmethod
    def _ttl(ttl_s: int) -> int:
        ttl = int(ttl_s)
        if not 0 < ttl <= MAX_PRESIGN_TTL_S:
            raise ValueError(f"ttl_s must be in 1..{MAX_PRESIGN_TTL_S}")
        return ttl


class MemoryBlobStore(_Refs):
    """In-process BlobStore for tests and the memory backend."""

    def __init__(self, bucket: str = "memory"):
        super().__init__(bucket)
        self._objects: dict[str, tuple[bytes, str]] = {}
        self._lock = threading.Lock()

    def put(self, key, data, *, tenant_id, content_type="application/json"):
        _check_key(key, tenant_id)
        with self._lock:
            self._objects[key] = (bytes(data), content_type)
        return self._ref(key)

    def get(self, ref, *, tenant_id):
        key = self._key(ref, tenant_id)
        with self._lock:
            if key not in self._objects:
                raise LookupError("blob not found")
            return self._objects[key][0]

    def delete(self, ref, *, tenant_id):
        key = self._key(ref, tenant_id)
        with self._lock:
            self._objects.pop(key, None)

    def presign(self, ref, *, tenant_id, ttl_s=300):
        if tenant_id is None:
            raise ValueError("presign needs the caller's tenant_id")
        key, ttl = self._key(ref, tenant_id), self._ttl(ttl_s)
        return f"memory://{self.bucket}/{key}?expires={ttl}"


class S3BlobStore(_Refs):
    """BlobStore on one S3 bucket; `client` is a boto3 S3 client, `kms_key_id` the evidence CMK."""

    def __init__(self, client, bucket: str, kms_key_id: str):
        super().__init__(bucket)
        if not kms_key_id:
            raise ValueError("kms_key_id is required (SSE-KMS)")
        self.client, self.kms_key_id = client, kms_key_id

    def put(self, key, data, *, tenant_id, content_type="application/json"):
        _check_key(key, tenant_id)
        params = {"Bucket": self.bucket, "Key": key, "Body": bytes(data), "ContentType": content_type,
                  "ServerSideEncryption": "aws:kms", "SSEKMSKeyId": self.kms_key_id}
        if tenant_id is not None:
            params["SSEKMSEncryptionContext"] = base64.b64encode(
                json.dumps({"tenant_id": tenant_id}).encode("utf-8")).decode("ascii")
        self.client.put_object(**params)
        return self._ref(key)

    def get(self, ref, *, tenant_id):
        key = self._key(ref, tenant_id)
        try:
            resp = self.client.get_object(Bucket=self.bucket, Key=key)
        except Exception as e:  # botocore ClientError; matched by code so this module needs no botocore import
            code = getattr(e, "response", {}).get("Error", {}).get("Code")
            if code in ("NoSuchKey", "404"):
                raise LookupError("blob not found") from None
            raise
        return resp["Body"].read()

    def delete(self, ref, *, tenant_id):
        self.client.delete_object(Bucket=self.bucket, Key=self._key(ref, tenant_id))

    def presign(self, ref, *, tenant_id, ttl_s=300):
        if tenant_id is None:
            raise ValueError("presign needs the caller's tenant_id")
        key, ttl = self._key(ref, tenant_id), self._ttl(ttl_s)
        return self.client.generate_presigned_url("get_object", Params={"Bucket": self.bucket, "Key": key},
                                                  ExpiresIn=ttl)
