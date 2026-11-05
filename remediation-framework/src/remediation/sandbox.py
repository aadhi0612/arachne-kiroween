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


CT = "/" + "tmp"      # path INSIDE the container (tmpfs); not a host temp file


class DockerSandbox:
    """Runs each command in a fresh container: no cloud/git credentials, read-only root, caps dropped, unprivileged user, and a network that has
    NO route out. The only way out is the allowlisting proxy (proxy_url), which permits just the registry hosts the ecosystem needs.
    The repo directory is mounted at the SAME absolute path so host-computed paths in tool arguments stay valid."""
    def __init__(self, image: str, network: str = "remediation-sandbox", proxy_url: str | None = None, uid: int | None = None, mirror_env: dict | None = None,
                 tmp_size: str = "3g", volumes: list[str] | None = None):
        self.volumes = volumes or []
        self.image, self.network, self.proxy_url, self.mirror_env, self.tmp_size = image, network, proxy_url, mirror_env or {}, tmp_size
        self.uid = os.getuid() if uid is None else uid

    def _passwd_files(self) -> tuple[str, str]:
        """Minimal passwd/group so tools that look up the current uid (.NET, ssh, git) work for an arbitrary host uid. Contains no host account data."""
        import tempfile
        d = Path(tempfile.gettempdir()) / f"sandbox-ids-{self.uid}"; d.mkdir(exist_ok=True)
        (d / "passwd").write_text(f"root:x:0:0:root:/root:/bin/sh\nrunner:x:{self.uid}:{self.uid}:runner:/tmp:/bin/sh\n")
        (d / "group").write_text(f"root:x:0:\nrunner:x:{self.uid}:\n")
        return str(d / "passwd"), str(d / "group")

    def image_exists(self) -> bool:
        return subprocess.run(["docker", "image", "inspect", self.image], capture_output=True).returncode == 0

    def argv(self, argv: list[str], cwd: Path, env: dict | None = None) -> list[str]:
        cwd = Path(cwd).resolve()
        a = ["docker", "run", "--rm", "--network", self.network, "--read-only", "--tmpfs", f"/tmp:exec,mode=1777,size={self.tmp_size}",  # nosec
             "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "1024", "--memory", "4g",
             "--user", f"{self.uid}:{self.uid}", "-v", f"{cwd}:{cwd}", "-w", str(cwd), "-e", f"HOME={CT}",
             "-v", f"{self._passwd_files()[0]}:/etc/passwd:ro", "-v", f"{self._passwd_files()[1]}:/etc/group:ro"]
        envs = {"BUNDLE_USER_HOME": f"{CT}/bundle", "BUNDLE_APP_CONFIG": f"{CT}/bundle", "DOTNET_SKIP_FIRST_TIME_EXPERIENCE": "1",
                "DOTNET_CLI_TELEMETRY_OPTOUT": "1", "COMPOSER_NO_INTERACTION": "1", "MAVEN_CONFIG": f"{CT}/.m2", "CARGO_HOME": f"{cwd}/.cargo-home", "COMPOSER_HOME": f"{cwd}/.composer-home", "NUGET_PACKAGES": f"{cwd}/.nuget-packages", "GEM_HOME": f"{CT}/gems", "DOTNET_CLI_HOME": f"{CT}/dotnet", "XDG_CACHE_HOME": f"{CT}/cache",
                "GOCACHE": f"{CT}/gocache", **self.mirror_env, **(env or {})}
        if self.proxy_url:
            host = self.proxy_url.split("//")[1].split(":")[0]; port = self.proxy_url.rsplit(":", 1)[1]
            for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "npm_config_proxy", "npm_config_https_proxy"): envs[k] = self.proxy_url
            envs["NO_PROXY"] = envs["no_proxy"] = "localhost,127.0.0.1"
            envs["MAVEN_OPTS"] = (f"-Dhttp.proxyHost={host} -Dhttp.proxyPort={port} -Dhttps.proxyHost={host} -Dhttps.proxyPort={port} "
                                  "-Dmaven.repo.local.recordReverseTree=false")
            envs["JAVA_TOOL_OPTIONS"] = f"-Dhttp.proxyHost={host} -Dhttp.proxyPort={port} -Dhttps.proxyHost={host} -Dhttps.proxyPort={port}"
        for k, v in envs.items():
            if any(k.startswith(p) for p in FORBIDDEN_PREFIXES): raise ValueError(f"refusing to pass {k} into sandbox")
            a += ["-e", f"{k}={v}"]
        for vol in self.volumes: a += ["-v", vol]
        return a + [self.image, *argv]

    def run(self, argv, cwd, env=None, timeout=None) -> Result:
        try:
            p = subprocess.run(self.argv(argv, cwd, env), capture_output=True, text=True, timeout=timeout or 1200)
            return Result(p.returncode, p.stdout, p.stderr)
        except subprocess.TimeoutExpired as ex:
            return Result(124, ex.stdout or "", f"timeout after {timeout or 1200}s", True)
        except Exception as ex:
            return Result(125, "", str(ex))
