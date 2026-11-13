"""BlobStore (spec 1.5 item size / 7 KMS): one contract over the in-memory store and S3BlobStore (on a dict-backed S3
client fake), plus the exact S3 request parameters (botocore Stubber: SSE-KMS, key id, tenant encryption context) and
local presigning. No real AWS call is made; real S3/KMS behaviour (encryption context enforcement) is unverified here."""
import base64
import json

import boto3
import pytest
from botocore.config import Config
from botocore.exceptions import ClientError
from botocore.stub import Stubber

from remediation.store.blobs import BlobStore, MemoryBlobStore, S3BlobStore, evidence_key
from remediation.store.errors import ScopeViolation

BUCKET, KMS = "arachne-dev-evidence", "arn:aws:kms:us-east-1:111122223333:key/abcd"


class FakeS3:
    """The four S3 client calls S3BlobStore makes, over a dict; misses raise the ClientError real S3 raises."""

    def __init__(self):
        self.objects: dict[tuple[str, str], dict] = {}

    def put_object(self, **kw):
        self.objects[(kw["Bucket"], kw["Key"])] = kw
        return {}

    def get_object(self, Bucket, Key):
        if (Bucket, Key) not in self.objects:
            raise ClientError({"Error": {"Code": "NoSuchKey", "Message": "missing"}}, "GetObject")
        body = self.objects[(Bucket, Key)]["Body"]

        class Body:
            def read(self):
                return body
        return {"Body": Body()}

    def delete_object(self, Bucket, Key):
        self.objects.pop((Bucket, Key), None)
        return {}

    def generate_presigned_url(self, op, Params, ExpiresIn):
        return f"https://{Params['Bucket']}.s3.example/{Params['Key']}?X-Amz-Expires={ExpiresIn}"


@pytest.fixture(params=["memory", "s3"])
def blobs(request):
    return MemoryBlobStore(BUCKET) if request.param == "memory" else S3BlobStore(FakeS3(), BUCKET, KMS)


def _s3_client():
    return boto3.client("s3", region_name="us-east-1", aws_access_key_id="AKIDEXAMPLE",
                        aws_secret_access_key="secret-example",  # dummy: nothing leaves the process
                        config=Config(signature_version="s3v4"))  # SSE-KMS objects need SigV4 URLs


# Contract --------------------------------------------------------------------------------------------------------------
def test_satisfies_protocol(blobs):
    assert isinstance(blobs, BlobStore)


def test_round_trip(blobs):
    ref = blobs.put("t1/j1.json", b'{"a": 1}', tenant_id="t1")
    assert ref == f"s3://{BUCKET}/t1/j1.json"
    assert blobs.get(ref, tenant_id="t1") == b'{"a": 1}'
    assert blobs.get(ref, tenant_id=None) == b'{"a": 1}'  # system scope reads any tenant's blob


def test_put_overwrites(blobs):
    blobs.put("t1/j1.json", b"one", tenant_id="t1")
    ref = blobs.put("t1/j1.json", b"two", tenant_id="t1")
    assert blobs.get(ref, tenant_id="t1") == b"two"


def test_missing_blob_is_lookup_error(blobs):
    with pytest.raises(LookupError):
        blobs.get(f"s3://{BUCKET}/t1/nope.json", tenant_id="t1")


def test_delete(blobs):
    ref = blobs.put("t1/j1.json", b"x", tenant_id="t1")
    blobs.delete(ref, tenant_id="t1")
    with pytest.raises(LookupError):
        blobs.get(ref, tenant_id="t1")
    blobs.delete(ref, tenant_id="t1")  # idempotent


def test_other_tenant_ref_refused(blobs):
    ref = blobs.put("t1/j1.json", b"secret", tenant_id="t1")
    for call in (lambda: blobs.get(ref, tenant_id="t2"), lambda: blobs.delete(ref, tenant_id="t2"),
                 lambda: blobs.presign(ref, tenant_id="t2")):
        with pytest.raises(ScopeViolation):
            call()
    assert blobs.get(ref, tenant_id="t1") == b"secret"  # the refused delete removed nothing


def test_put_outside_own_prefix_refused(blobs):
    with pytest.raises(ScopeViolation):
        blobs.put("t2/j1.json", b"x", tenant_id="t1")


def test_tenant_prefix_needs_the_separator(blobs):
    """Tenant `a` must not reach tenant `ab`'s keys: the check is on `a/`, not on `a`."""
    ref = blobs.put("ab/j1.json", b"x", tenant_id="ab")
    with pytest.raises(ScopeViolation):
        blobs.get(ref, tenant_id="a")
    with pytest.raises(ScopeViolation):
        blobs.put("ab/j2.json", b"x", tenant_id="a")


def test_empty_tenant_is_not_system_scope(blobs):
    ref = blobs.put("t1/j1.json", b"x", tenant_id="t1")
    with pytest.raises(ValueError):
        blobs.get(ref, tenant_id="")
    with pytest.raises(ValueError):
        blobs.put("/j1.json", b"x", tenant_id="")


def test_foreign_bucket_or_malformed_ref_refused(blobs):
    with pytest.raises(ScopeViolation):
        blobs.get("s3://someone-else/t1/j1.json", tenant_id="t1")
    with pytest.raises(ValueError):
        blobs.get("t1/j1.json", tenant_id="t1")


def test_presign_own_blob(blobs):
    ref = blobs.put("t1/j1.json", b"x", tenant_id="t1")
    url = blobs.presign(ref, tenant_id="t1")
    assert "t1/j1.json" in url
    with pytest.raises(ValueError):
        blobs.presign(ref, tenant_id="t1", ttl_s=0)


def test_evidence_key():
    assert evidence_key("t1", "j1") == "t1/j1.json"


# S3 specifics ------------------------------------------------------------------------------------------------------------
def test_s3_put_passes_kms_and_encryption_context():
    client = _s3_client()
    ctx = base64.b64encode(json.dumps({"tenant_id": "t1"}).encode()).decode()
    with Stubber(client) as stub:
        stub.add_response("put_object", {}, {
            "Bucket": BUCKET, "Key": "t1/j1.json", "Body": b"{}", "ContentType": "application/json",
            "ServerSideEncryption": "aws:kms", "SSEKMSKeyId": KMS, "SSEKMSEncryptionContext": ctx})
        assert S3BlobStore(client, BUCKET, KMS).put("t1/j1.json", b"{}", tenant_id="t1") == f"s3://{BUCKET}/t1/j1.json"
        stub.assert_no_pending_responses()


def test_s3_put_without_tenant_has_no_encryption_context():
    client = _s3_client()
    with Stubber(client) as stub:
        stub.add_response("put_object", {}, {
            "Bucket": BUCKET, "Key": "sys/x.bin", "Body": b"x", "ContentType": "application/octet-stream",
            "ServerSideEncryption": "aws:kms", "SSEKMSKeyId": KMS})
        S3BlobStore(client, BUCKET, KMS).put("sys/x.bin", b"x", tenant_id=None, content_type="application/octet-stream")
        stub.assert_no_pending_responses()


def test_s3_presign_is_a_get_with_the_ttl():
    url = S3BlobStore(_s3_client(), BUCKET, KMS).presign(f"s3://{BUCKET}/t1/j1.json", tenant_id="t1", ttl_s=120)
    assert "t1/j1.json" in url and "X-Amz-Expires=120" in url and BUCKET in url


def test_presign_refuses_other_tenant():
    s3 = S3BlobStore(_s3_client(), BUCKET, KMS)
    with pytest.raises(ScopeViolation):
        s3.presign(f"s3://{BUCKET}/t1/j1.json", tenant_id="t2")
    with pytest.raises(ScopeViolation):
        MemoryBlobStore(BUCKET).presign(f"s3://{BUCKET}/t1/j1.json", tenant_id="t2")


def test_s3_other_client_errors_propagate():
    class Denied(FakeS3):
        def get_object(self, Bucket, Key):
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "GetObject")
    with pytest.raises(ClientError):
        S3BlobStore(Denied(), BUCKET, KMS).get(f"s3://{BUCKET}/t1/j1.json", tenant_id="t1")
