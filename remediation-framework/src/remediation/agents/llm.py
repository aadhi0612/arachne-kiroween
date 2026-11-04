"""LLM interface. The model is given NO tools; it returns text which is parsed and gated by the orchestrator."""
from __future__ import annotations
import json, re
from typing import Protocol
import httpx


class LLMClient(Protocol):
    name: str
    def complete(self, system: str, user: str, max_tokens: int = 2000) -> str: ...


class MockLLM:
    """Deterministic test double. It only knows what is in the prompt: it applies `[PACK] REWRITE p => r`
    lines to first-party files shown in the prompt. With no pack lines it answers 'cannot determine'.
    Eval numbers using it measure the plumbing and the value of pack FACTS, not real model capability."""
    name = "mock"

    def __init__(self): self.calls = 0

    def complete(self, system, user, max_tokens=2000):
        self.calls += 1
        rewrites = re.findall(r"\[PACK\] REWRITE (.+?) => (.*)", user)
        files = re.findall(r"<file path=\"(.+?)\">\n(.*?)\n</file>", user, flags=re.S)
        edits = []
        for path, body in files:
            for pat, rep in rewrites:
                if re.search(pat, body):
                    edits.append({"path": path, "old": re.search(pat, body).group(0), "new": re.sub(pat, rep, re.search(pat, body).group(0))})
        if not edits:
            return json.dumps({"edits": [], "explanation": "cannot determine a fix from provided context"})
        return json.dumps({"edits": edits, "explanation": "applied documented API migration from knowledge pack"})


class AnthropicLLM:
    name = "anthropic"
    def __init__(self, api_key: str, model: str, base_url="https://api.anthropic.com", client: httpx.Client | None = None):
        self.key, self.model, self.base = api_key, model, base_url
        self.c = client or httpx.Client(timeout=120)

    def complete(self, system, user, max_tokens=2000):
        r = self.c.post(f"{self.base}/v1/messages", headers={"x-api-key": self.key, "anthropic-version": "2023-06-01"},
                        json={"model": self.model, "max_tokens": max_tokens, "system": system,
                              "messages": [{"role": "user", "content": user}]})
        r.raise_for_status()
        return "".join(b.get("text", "") for b in r.json()["content"])


class BedrockLLM:
    name = "bedrock"
    def __init__(self, model_id: str, region: str, client=None):
        import boto3
        self.model_id = model_id
        self.c = client or boto3.client("bedrock-runtime", region_name=region)

    def complete(self, system, user, max_tokens=2000):
        r = self.c.converse(modelId=self.model_id, system=[{"text": system}],
                            messages=[{"role": "user", "content": [{"text": user}]}],
                            inferenceConfig={"maxTokens": max_tokens})
        return "".join(p.get("text", "") for p in r["output"]["message"]["content"])
