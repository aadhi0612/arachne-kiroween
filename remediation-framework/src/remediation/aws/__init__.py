"""boto3 client construction for non-store AWS calls (the store lint allows boto3 only in store/, aws/, secrets.py)."""
from __future__ import annotations


def client(service: str):
    import boto3
    return boto3.client(service)
