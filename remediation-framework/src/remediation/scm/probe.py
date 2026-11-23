"""Network side of connecting a repository: DNS check, anonymous visibility probe, hardened anonymous git.

All of it is unauthenticated (a connection token is never sent here) and injectable for tests (`resolver`, `http`,
`run`). Public/private is detected at connect time:
  GitHub     GET https://api.github.com/repos/{o}/{r}             200 -> `private` field; 404 -> private or missing
  GitLab     GET https://{host}/api/v4/projects/{url-encoded}     200 -> `visibility`; 404 -> private or missing
  Bitbucket  GET https://api.bitbucket.org/2.0/repositories/{w}/{r}  200 -> `is_private`; 403/404 -> private
  Azure DevOps / Any Git: no anonymous API -> anonymous `git ls-remote`: success = public, an auth prompt = private,
             anything else = unknown.
Network trouble (timeouts, 429, 5xx) yields "unknown", never a guess. Redirects are never followed.

Hardened git (connect-time ls-remote and Service.checkout's clone): https only (`protocol.allow=never` +
`protocol.https.allow=always`), no redirects (`http.followRedirects=false`), no credential prompt or helper
(GIT_TERMINAL_PROMPT=0, empty credential.helper, GIT_ASKPASS=/bin/false), no system/global config, and the host
pinned to the address check_host() just verified (`http.curloptResolve`) so a DNS change between check and
connect cannot reach an internal address.
"""
from __future__ import annotations

import os
import subprocess
from urllib.parse import quote

import httpx

from .registry import RepoRef, check_host, default_resolver

PUBLIC, PRIVATE, UNKNOWN = "public", "private", "unknown"
_AUTH_HINTS = ("authentication failed", "could not read username", "terminal prompts disabled", "401", "403",
               "not authorized", "unauthorized")


def git_argv(host: str, addr: str) -> list[str]:
    pin = f"[{addr}]" if ":" in addr else addr
    return ["git", "-c", "protocol.allow=never", "-c", "protocol.https.allow=always", "-c", "http.followRedirects=false",
            "-c", "credential.helper=", "-c", f"http.curloptResolve={host}:443:{pin}"]


# Basic-auth user names each provider documents for a token used over https git. Azure DevOps and Any Git are not here:
# private repositories on them are refused for scans and fix jobs.
CLONE_USERS = {"github": "x-access-token", "gitlab": "oauth2", "bitbucket": "x-token-auth"}


def clone_auth_env(ref: RepoRef, token: str) -> dict:
    """Environment entries that give ONE git process an `Authorization: Basic base64(user:token)` header, scoped to
    https://<host>/ (`http.<url>.extraHeader`) and set through GIT_CONFIG_COUNT/KEY/VALUE (git >= 2.31), not `-c`:
    so the token is never in argv (process listings, TimeoutExpired messages, logs), never in the URL, never written to
    any config file. Merge into git_env() for that one call only."""
    user = CLONE_USERS[ref.provider]
    import base64
    hdr = "Authorization: Basic " + base64.b64encode(f"{user}:{token}".encode()).decode()
    return {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": f"http.https://{ref.host}/.extraheader", "GIT_CONFIG_VALUE_0": hdr}


def redact(text: str, token: str | None) -> str:
    """`text` with the token and every base64 header form of it replaced (git never prints them; defence in depth)."""
    if not token or not text: return text or ""
    import base64
    out = text.replace(token, "[redacted]")
    for user in set(CLONE_USERS.values()):
        out = out.replace(base64.b64encode(f"{user}:{token}".encode()).decode(), "[redacted]")
    return out


def git_env() -> dict:
    keep = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "SSL_CERT_FILE", "SSL_CERT_DIR", "HTTPS_PROXY", "NO_PROXY")
            if k in os.environ}
    return {**keep, "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "/bin/false", "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null", "GCM_INTERACTIVE": "never"}


class ScmNet:
    def __init__(self, resolver=default_resolver, http: httpx.Client | None = None, run=subprocess.run):
        self.resolver, self.run = resolver, run
        self.http = http or httpx.Client(timeout=8, follow_redirects=False, headers={"User-Agent": "arachne-connect"})

    def check(self, ref: RepoRef) -> list[str]:
        return check_host(ref.host, self.resolver)

    def visibility(self, ref: RepoRef) -> str:
        if ref.provider in ("azure", "git"):
            return self._ls_remote(ref)
        url = {"github": f"https://api.github.com/repos/{ref.repo_id}",
               "gitlab": f"https://{ref.host}/api/v4/projects/{quote(ref.repo_id, safe='')}",
               "bitbucket": f"https://api.bitbucket.org/2.0/repositories/{ref.repo_id}"}[ref.provider]
        try:
            r = self.http.get(url)
        except httpx.HTTPError:
            return UNKNOWN
        if r.status_code == 403 and (r.headers.get("x-ratelimit-remaining") == "0" or "rate limit" in r.text.lower()):
            return UNKNOWN                       # anonymous API quota spent: not evidence of a private repo
        if r.status_code in (401, 403, 404):
            return PRIVATE
        if r.status_code != 200:
            return UNKNOWN
        try: j = r.json()
        except ValueError: return UNKNOWN
        if ref.provider == "github": return PRIVATE if j.get("private") else PUBLIC
        if ref.provider == "gitlab": return PUBLIC if j.get("visibility", "public") == "public" else PRIVATE
        return PRIVATE if j.get("is_private") else PUBLIC

    def _ls_remote(self, ref: RepoRef) -> str:
        addrs = self.check(ref)
        argv = git_argv(ref.host, addrs[0]) + ["ls-remote", "--heads", "--", ref.clone_url]
        try:
            r = self.run(argv, capture_output=True, text=True, timeout=20, env=git_env())
        except (subprocess.TimeoutExpired, OSError):
            return UNKNOWN
        if r.returncode == 0:
            return PUBLIC
        err = (r.stderr or "").lower()
        if any(h in err for h in _AUTH_HINTS) or "not found" in err or "404" in err:
            return PRIVATE
        return UNKNOWN
