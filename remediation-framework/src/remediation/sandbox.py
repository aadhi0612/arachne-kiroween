"""Sandbox abstraction. Jobs never see cloud credentials or git credentials.

LocalProcessSandbox: scrubbed environment (explicit allowlist), private HOME, timeouts. Used for tests/demo.
DockerSandbox: builds a `docker run` argv (no creds, read-only root, dropped caps, egress only to the
mirror network). Its argv is unit-tested; its end-to-end run is NOT tested in this repo (see README).
"""
from __future__ import annotations
import os, subprocess
from dataclasses import dataclass
from pathlib import Path

ENV_ALLOW = ("PATH", "LANG", "LC_ALL")
FORBIDDEN_PREFIXES = ("AWS_", "GITHUB_", "GH_", "ANTHROPIC_", "GIT_ASKPASS", "SSH_", "NPM_TOKEN", "PIP_INDEX")


@dataclass
class Result:
    code: int
    out: str
    err: str
    timed_out: bool = False

    @property
    def ok(self): return self.code == 0


def scrub_env(extra: dict | None, home: Path) -> dict:
    env = {k: os.environ[k] for k in ENV_ALLOW if k in os.environ}
    env["HOME"] = str(home)
    for k, v in (extra or {}).items():
        if any(k.startswith(p) for p in FORBIDDEN_PREFIXES):
            raise ValueError(f"refusing to pass {k} into sandbox")
        env[k] = v
    return env


class LocalProcessSandbox:
    def __init__(self, home: Path, timeout: int = 300, extra_env: dict | None = None):
        self.home = Path(home); self.home.mkdir(parents=True, exist_ok=True)
        self.timeout = timeout; self.extra_env = extra_env or {}

    def run(self, argv: list[str], cwd: Path, env: dict | None = None, timeout: int | None = None) -> Result:
        e = scrub_env({**self.extra_env, **(env or {})}, self.home)
        try:
            p = subprocess.run(argv, cwd=cwd, env=e, capture_output=True, text=True, timeout=timeout or self.timeout)
            return Result(p.returncode, p.stdout, p.stderr)
        except subprocess.TimeoutExpired as ex:
            return Result(124, ex.stdout or "", f"timeout after {timeout or self.timeout}s", True)
        except FileNotFoundError as ex:
            return Result(127, "", str(ex))


class DockerSandbox:
    def __init__(self, image: str, network: str = "mirror-only", mirror_env: dict | None = None):
        self.image, self.network, self.mirror_env = image, network, mirror_env or {}

    def argv(self, argv: list[str], cwd: Path) -> list[str]:
        a = ["docker", "run", "--rm", "--network", self.network, "--read-only", "--tmpfs", "/tmp",  # nosec B108
             "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "512",
             "--memory", "2g", "--user", "10001:10001", "-v", f"{cwd}:/work", "-w", "/work"]
        for k, v in self.mirror_env.items():
            if any(k.startswith(p) for p in FORBIDDEN_PREFIXES):
                raise ValueError(k)
            a += ["-e", f"{k}={v}"]
        return a + [self.image, *argv]

    def run(self, argv, cwd, env=None, timeout=None) -> Result:
        try:
            p = subprocess.run(self.argv(argv, cwd), capture_output=True, text=True, timeout=timeout or 600)
            return Result(p.returncode, p.stdout, p.stderr)
        except Exception as ex:
            return Result(125, "", str(ex))
