"""boto3 client construction for non-store AWS calls (the store lint allows boto3 only in store/, aws/, secrets.py)."""
from __future__ import annotations


def client(service: str):
    import boto3
    return boto3.client(service)


def s3_reader_client():
    """S3 client for request-path reads (the advisory feed): short timeouts and one retry, so an unreachable bucket fails
    well inside the API's 29 s limit and the caller serves what it already has."""
    import boto3
    from botocore.config import Config
    return boto3.client("s3", config=Config(connect_timeout=3, read_timeout=15, retries={"max_attempts": 2, "mode": "standard"}))
