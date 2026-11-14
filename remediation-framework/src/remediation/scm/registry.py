"""SCM providers: what a repository reference may look like, where it lives, how it is cloned, and which adapter opens
its pull/merge requests.

Every user-typed repository goes through `parse()` (shape + charset + host allowlist) and then `check_host()` (DNS:
every address must be public) before anything is stored, probed or cloned. `check_host()` runs AGAIN at clone time
(`Service.checkout`) because DNS can change between connect and clone; the clone then pins the address it checked.

Rules (strict on purpose; the host is user input and the API process makes requests to it):
  - https only, port 443 only, no userinfo (credentials) in a URL, no query or fragment;
  - hostnames only: no IP literal in any spelling (dotted, decimal, hex, IPv6, bracketed), LDH labels, alphabetic TLD,
    ASCII only (a Unicode look-alike of github.com is refused, not punycoded into something else);
  - never localhost / *.local / *.internal / *.arpa / cloud metadata names;
  - every DNS answer must be a globally routable address (no private, loopback, link-local incl. 169.254.169.254,
    CGNAT, multicast, reserved; IPv4-mapped IPv6 is unwrapped first);
  - provider host allowlist: github.com, gitlab.com (+ SCM_GITLAB_HOSTS, comma separated self-hosted GitLab hosts),
    bitbucket.org, dev.azure.com. "Any Git" accepts any public DNS name that passes the rules above.

Repository keys (the per-tenant unique `projects.repo`): GitHub keeps `owner/repo` (webhooks and the operator
GitHub adapter look projects up by it); every other provider is host-qualified (`gitlab.com/group/proj`,
`bitbucket.org/ws/repo`, `dev.azure.com/org/project/repo`, `git.example.org/path/repo`) so the same path on two
providers never collides. Keys are lower-cased: all four hosted providers treat repository paths case-insensitively.

PR/MR adapters: GitHub is live-tested (scm/github.py). GitLab, Bitbucket Cloud and Azure DevOps are BETA: built and
tested against the vendors' documented request/response shapes with mocked HTTP only, not yet against a live account.
"Any Git" has no PR API: verified fixes are exported as a patch.
"""
from __future__ import annotations

import ipaddress
import os
import re
import socket
from dataclasses import dataclass
from urllib.parse import quote, unquote, urlsplit

PROVIDERS = ("github", "gitlab", "bitbucket", "azure", "git")
LABELS = {"github": "GitHub", "gitlab": "GitLab", "bitbucket": "Bitbucket", "azure": "Azure DevOps", "git": "Git"}
BETA_PR = frozenset({"gitlab", "bitbucket", "azure"})      # PR creation verified against documented shapes only
PR_CAPABLE = frozenset({"github", "gitlab", "bitbucket", "azure"})
FIXED_HOSTS = {"github": "github.com", "bitbucket": "bitbucket.org", "azure": "dev.azure.com", "gitlab": "gitlab.com"}

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_TLD = re.compile(r"^[a-z][a-z0-9-]*[a-z0-9]$|^[a-z]$")
_BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".arpa", ".home", ".lan", ".corp", ".intranet", ".test",
                     ".invalid", ".example")
_BLOCKED_HOSTS = {"localhost", "metadata", "metadata.google.internal", "instance-data", "instance-data.ec2.internal"}
_SEG = re.compile(r"^[A-Za-z0-9._-]{1,100}$")              # owner / repo / group / workspace / slug
_AZ_SEG = re.compile(r"^[A-Za-z0-9._ -]{1,100}$")          # Azure project and repo names may contain spaces
_GIT_SEG = re.compile(r"^[A-Za-z0-9._~-]{1,100}$")


class InvalidRepo(ValueError):
    """A human-readable reason the repository reference was refused (safe to show; never contains a credential)."""


@dataclass(frozen=True)
class RepoRef:
    provider: str
    host: str
    repo_id: str          # provider-native path: owner/repo, group/sub/proj, ws/slug, org/project/repo, path/on/host

    @property
    def key(self) -> str:
        """The per-tenant unique `projects.repo` value."""
        return self.repo_id.lower() if self.provider == "github" else f"{self.host}/{self.repo_id}".lower()

    @property
    def clone_url(self) -> str:
        return clone_url(self)

    @property
    def web_url(self) -> str:
        if self.provider == "azure":
            org, project, repo = self.repo_id.split("/")
            return f"https://dev.azure.com/{quote(org)}/{quote(project)}/_git/{quote(repo)}"
        return f"https://{self.host}/{self.repo_id}"

    def to_params(self) -> dict:
        return {"provider": self.provider, "host": self.host, "repo_id": self.repo_id}


def gitlab_hosts(env=os.environ) -> set[str]:
    extra = {h.strip().lower().rstrip(".") for h in (env.get("SCM_GITLAB_HOSTS") or "").split(",") if h.strip()}
    return {"gitlab.com"} | extra


def _ascii_host(host: str) -> str:
    h = (host or "").strip().lower().rstrip(".")
    if not h:
        raise InvalidRepo("Enter a host name.")
    if not h.isascii():
        raise InvalidRepo("Host names must be plain ASCII (internationalised look-alike names are refused).")
    return h


def check_hostname(host: str) -> str:
    """Syntax-only host checks (no DNS). Returns the normalised host."""
    h = _ascii_host(host)
    if h.startswith("[") or ":" in h:
        raise InvalidRepo("IP addresses are not allowed; use the repository's DNS name.")
    try:
        ipaddress.ip_address(h)
        raise InvalidRepo("IP addresses are not allowed; use the repository's DNS name.")
    except ValueError:
        pass
    labels = h.split(".")
    if len(h) > 253 or len(labels) < 2 or not all(_LABEL.match(x) for x in labels) or not _TLD.match(labels[-1]):
        raise InvalidRepo("That is not a valid public host name.")
    if h in _BLOCKED_HOSTS or h.endswith(_BLOCKED_SUFFIXES):
        raise InvalidRepo("Internal and local host names are not allowed.")
    return h


def _public_ip(addr: str) -> bool:
    ip = ipaddress.ip_address(addr.split("%")[0])
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        elif ip.sixtofour is not None:
            ip = ip.sixtofour
    return ip.is_global and not ip.is_multicast and not ip.is_reserved


def default_resolver(host: str) -> list[str]:
    return sorted({ai[4][0] for ai in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)})


def check_host(host: str, resolver=default_resolver) -> list[str]:
    """Hostname rules + DNS: every address must be public. Returns the checked addresses (the clone pins one)."""
    h = check_hostname(host)
    try:
        addrs = list(resolver(h))
    except (OSError, UnicodeError):
        raise InvalidRepo(f"{h} could not be resolved. Check the host name.") from None
    if not addrs:
        raise InvalidRepo(f"{h} could not be resolved. Check the host name.")
    if not all(_public_ip(a) for a in addrs):
        raise InvalidRepo(f"{h} resolves to a private or internal address, which is not allowed.")
    return addrs


def _split_url(text: str) -> tuple[str, str]:
    """(host, path) of an https URL; refuses every other scheme, userinfo, ports other than 443, query, fragment."""
    if any(c in text for c in "\\\r\n\t\x00") or any(ord(c) < 32 for c in text):
        raise InvalidRepo("The URL contains characters that are not allowed.")
    u = urlsplit(text)
    if u.scheme.lower() != "https":
        raise InvalidRepo("Only https:// URLs are supported.")
    if u.username is not None or u.password is not None or "@" in u.netloc:
        raise InvalidRepo("Remove the user name or password from the URL; add a token in the Access step instead.")
    if u.query or u.fragment:
        raise InvalidRepo("Remove the ?query or #fragment from the URL.")
    try:
        port = u.port
    except ValueError:
        raise InvalidRepo("That URL has an invalid port.") from None
    if port not in (None, 443):
        raise InvalidRepo("Only the standard https port (443) is supported.")
    host = u.hostname or ""
    if not host:
        raise InvalidRepo("The URL has no host.")
    return host, unquote(u.path)


def _segments(path: str) -> list[str]:
    p = path.strip().strip("/")
    if p.endswith(".git"):
        p = p[:-4]
    segs = [s for s in p.split("/")]
    if any(s in ("", ".", "..") for s in segs):
        raise InvalidRepo("The repository path is not valid.")
    return segs


def parse(provider: str, text: str, host: str | None = None, env=os.environ) -> RepoRef:
    """Normalise `owner/repo`, `org/project/repo`, a clone URL or a web URL into a RepoRef (no network)."""
    if provider not in PROVIDERS:
        raise InvalidRepo("Choose a provider: GitHub, GitLab, Bitbucket, Azure DevOps or Any Git.")
    text = (text or "").strip()
    if not text:
        raise InvalidRepo("Enter the repository.")
    if len(text) > 400:
        raise InvalidRepo("That repository reference is too long.")
    is_url = "://" in text
    if not is_url and provider == "git":
        raise InvalidRepo("Enter the full https:// clone URL.")
    if is_url:
        url_host, path = _split_url(text)
        url_host = check_hostname(url_host)
    else:
        if text.lower().startswith(("git@", "ssh:")):
            raise InvalidRepo("SSH addresses are not supported; use the https:// URL or owner/repo.")
        url_host, path = None, text

    if provider == "gitlab":
        allowed = gitlab_hosts(env)
        want = check_hostname(host) if host else None
        h = url_host or want or "gitlab.com"
        if want and url_host and want != url_host:
            raise InvalidRepo("The URL's host does not match the self-hosted host you entered.")
        if h not in allowed:
            raise InvalidRepo(f"{h} is not an allowed GitLab host. Ask your operator to add it to SCM_GITLAB_HOSTS.")
        segs = _segments(path)
        if "-" in segs:                                     # web URL: /group/proj/-/tree/main
            segs = segs[:segs.index("-")]
        if not 2 <= len(segs) <= 8 or not all(_SEG.match(s) for s in segs):
            raise InvalidRepo("Enter the project as group/project (subgroups allowed) or its URL.")
        return RepoRef("gitlab", h, "/".join(segs))

    if provider in ("github", "bitbucket"):
        h = FIXED_HOSTS[provider]
        if url_host and url_host not in (h, "www." + h):
            raise InvalidRepo(f"{LABELS[provider]} repositories live on {h}.")
        segs = _segments(path)
        if url_host and len(segs) > 2:                      # web URL with /tree/<branch>, /src/<ref>, /pulls ...
            segs = segs[:2]
        if len(segs) != 2 or not all(_SEG.match(s) for s in segs):
            raise InvalidRepo("Enter the repository as owner/repo or its URL." if provider == "github"
                              else "Enter the repository as workspace/repo or its URL.")
        return RepoRef(provider, h, "/".join(segs))

    if provider == "azure":
        if url_host and url_host != "dev.azure.com":
            raise InvalidRepo("Azure DevOps repositories live on dev.azure.com (the old *.visualstudio.com URLs "
                              "are not supported; use the dev.azure.com URL).")
        segs = _segments(path)
        if url_host:
            if len(segs) < 4 or segs[2] != "_git":
                raise InvalidRepo("Use the repository URL: https://dev.azure.com/org/project/_git/repo")
            segs = [segs[0], segs[1], segs[3]]
        if len(segs) != 3 or not _SEG.match(segs[0]) or not all(_AZ_SEG.match(s) for s in segs[1:]) \
                or any(s != s.strip() for s in segs):
            raise InvalidRepo("Enter the repository as org/project/repo or its URL.")
        return RepoRef("azure", "dev.azure.com", "/".join(segs))

    # any git (https only)
    if url_host in {h for h in FIXED_HOSTS.values()} | gitlab_hosts(env):
        raise InvalidRepo("That host has its own provider card; choose it instead of Any Git.")
    segs = _segments(path)
    if not 1 <= len(segs) <= 10 or not all(_GIT_SEG.match(s) for s in segs):
        raise InvalidRepo("The repository path may only contain letters, digits, '.', '_', '~' and '-'.")
    return RepoRef("git", url_host, "/".join(segs))


def from_params(scm: dict, env=os.environ) -> RepoRef:
    """Rebuild a RepoRef from a stored project's server-owned `params["scm"]` block and re-run the syntax checks (the
    stored clone URL is never trusted: it is derived again here)."""
    provider, host, repo_id = scm.get("provider"), scm.get("host"), scm.get("repo_id")
    if provider == "azure":
        org, project, repo = repo_id.split("/")
        ref = parse("azure", f"https://dev.azure.com/{quote(org)}/{quote(project)}/_git/{quote(repo)}", env=env)
    elif provider == "git":
        ref = parse("git", f"https://{host}/{repo_id}", env=env)
    else:
        ref = parse(provider, repo_id, host=host if provider == "gitlab" else None, env=env)
    if ref.repo_id != repo_id or ref.host != host:
        raise InvalidRepo("stored repository reference does not round-trip")
    return ref


def clone_url(ref: RepoRef) -> str:
    """Credential-free https clone URL."""
    if ref.provider == "azure":
        org, project, repo = ref.repo_id.split("/")
        return f"https://dev.azure.com/{quote(org)}/{quote(project)}/_git/{quote(repo)}"
    return f"https://{ref.host}/{ref.repo_id}.git"


# ---- adapters ------------------------------------------------------------------------------------------------------
def build_adapter(ref: RepoRef, token_provider, *, client=None, sleep=None, base_branch: str | None = None):
    """The PR/MR adapter for one connection: its token is used for `ref` ONLY (each adapter's ConnectionGuard /
    GitHubGuard allows exactly that repository, a write budget, `remediation/` branches, no deletions, no force)."""
    import time as _time
    kw = {"client": client, "sleep": sleep or _time.sleep}
    if ref.provider == "github":
        from .github import GitHubAdapter
        from .guard import GitHubGuard
        g = GitHubGuard(ref.repo_id, base_branch=base_branch or "main", dry_run=False)
        return GitHubAdapter(token_provider, g, **{k: v for k, v in kw.items() if v is not None})
    from .guard import ConnectionGuard
    guard = ConnectionGuard(ref.provider, ref.repo_id)
    if ref.provider == "gitlab":
        from .gitlab import GitLabAdapter
        return GitLabAdapter(token_provider, guard, host=ref.host, **kw)
    if ref.provider == "bitbucket":
        from .bitbucket import BitbucketAdapter
        return BitbucketAdapter(token_provider, guard, **kw)
    if ref.provider == "azure":
        from .azure import AzureDevOpsAdapter
        return AzureDevOpsAdapter(token_provider, guard, **kw)
    raise InvalidRepo("Any Git connections have no pull request API; download the patch instead.")
