import re
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src" / "remediation"
DYNAMO = re.compile(r"dynamodb|Table\(|TransactWriteItems|transact_write_items")
BOTO = re.compile(r"^\s*(import boto3|from boto3)", re.M)
# agents/llm.py lazily builds the Bedrock runtime client; that is model access, not storage.
BOTO_ALLOWED = ("store/", "aws/", "secrets.py", "agents/llm.py")


def _rel(p):
    return p.relative_to(SRC).as_posix()


def test_store_lint():
    bad = []
    for p in SRC.rglob("*.py"):
        rel, text = _rel(p), p.read_text()
        if not rel.startswith("store/") and DYNAMO.search(text):
            bad.append(f"{rel}: DynamoDB use outside store/")
        if not rel.startswith(BOTO_ALLOWED) and BOTO.search(text):
            bad.append(f"{rel}: boto3 import outside store/, aws/, secrets.py")
    assert not bad, bad


def test_lint_patterns_catch_violations():
    assert DYNAMO.search("c.transact_write_items(x)") and DYNAMO.search("t = Table(x)")
    assert BOTO.search("    import boto3\n") and BOTO.search("from boto3.dynamodb import x")
