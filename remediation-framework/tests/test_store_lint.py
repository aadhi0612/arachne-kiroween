import re
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src" / "remediation"
DYNAMO = re.compile(r"dynamodb|Table\(|TransactWriteItems|transact_write_items")
BOTO = re.compile(r"^\s*(import\s+(boto3|botocore)|from\s+(boto3|botocore)\b)"
                  r"|__import__\(\s*['\"](boto3|botocore)|import_module\(\s*['\"](boto3|botocore)", re.M)
# agents/llm.py lazily builds the Bedrock runtime client; that is model access, not storage.
BOTO_ALLOWED = ("store/", "aws/", "secrets.py", "agents/llm.py")


def violations(root: Path) -> list[str]:
    bad = []
    for p in root.rglob("*.py"):
        rel, text = p.relative_to(root).as_posix(), p.read_text()
        if not rel.startswith("store/") and DYNAMO.search(text):
            bad.append(f"{rel}: DynamoDB use outside store/")
        if not rel.startswith(BOTO_ALLOWED) and BOTO.search(text):
            bad.append(f"{rel}: boto3/botocore import outside store/, aws/, secrets.py")
    return bad


def _put(root, rel, body):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(body)


def test_store_lint():
    assert not violations(SRC)


BOTO_BAD = ["import boto3\n", "from boto3 import client\n", "import botocore\n", "from botocore.config import Config\n",
            "def f():\n    import boto3\n", "x = __import__('boto3')\n", "import importlib\nm = importlib.import_module(\"boto3\")\n"]
DYNAMO_BAD = ["t = Table(x)\n", "c.transact_write_items(x)\n", "TransactWriteItems = 1\n", "r = res.dynamodb\n"]


def test_lint_flags_violations_in_tmp_tree(tmp_path):
    for i, body in enumerate(BOTO_BAD + DYNAMO_BAD):
        root = tmp_path / str(i)
        _put(root, "pipeline.py", body)
        assert violations(root), body


def test_lint_allows_permitted_locations(tmp_path):
    for rel in ("store/x.py", "aws/y.py", "secrets.py", "agents/llm.py"):
        _put(tmp_path, rel, "import boto3\nfrom botocore.config import Config\n")
    _put(tmp_path, "store/d.py", "t = Table(x)\nc.transact_write_items(x)\n")
    _put(tmp_path, "other.py", "import json\n")
    assert violations(tmp_path) == []
