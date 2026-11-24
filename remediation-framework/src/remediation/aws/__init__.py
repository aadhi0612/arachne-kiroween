"""boto3 client construction for non-store AWS calls (the store lint allows boto3 only in store/, aws/, secrets.py)."""
from __future__ import annotations


def client(service: str):
    import boto3
    return boto3.client(service)


def scoped_client(service: str, access_key: str, secret_key: str, session_token: str, region: str = "us-east-1"):
    """A client built from explicit temporary credentials (the fix job's one-secret clone credentials)."""
    import boto3
    return boto3.client(service, region_name=region, aws_access_key_id=access_key, aws_secret_access_key=secret_key,
                        aws_session_token=session_token)


def s3_reader_client():
    """S3 client for request-path reads (the advisory feed): short timeouts and one retry, so an unreachable bucket fails
    well inside the API's 29 s limit and the caller serves what it already has."""
    import boto3
    from botocore.config import Config
    return boto3.client("s3", config=Config(connect_timeout=3, read_timeout=15, retries={"max_attempts": 2, "mode": "standard"}))
