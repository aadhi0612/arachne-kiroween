"""The fix-job sandbox for prod (the CodeBuild fix-job entrypoint, remediation.codebuild_job).

`strict_docker_factory` maps EVERY supported ecosystem to a DockerSandbox on a toolchain image and raises for anything
else. It never returns LocalProcessSandbox: unlike cli._docker_factory (dev testbed), which silently runs npm, pip,
yarn, poetry and go through LocalProcessSandbox, an unmapped ecosystem here is a configuration error, not a fallback.

Images: `<TOOLCHAIN_IMAGE_REPO>:<toolchain>-<TOOLCHAIN_TAG>` (docker/toolchains/<toolchain>.Dockerfile, pushed to the
toolchains ECR repo). Each container joins SANDBOX_NETWORK (an `--internal` docker network: no route out) and reaches
the allowlisted registries only through SANDBOX_PROXY_URL (remediation.egress_proxy), see scripts/sandbox_net.sh.
"""
from __future__ import annotations

import os
import subprocess  # nosec B404 - fixed docker argv, no shell

from .sandbox import DockerSandbox

# ecosystem name (ecosystems.REGISTRY) -> toolchain image key (docker/toolchains/<key>.Dockerfile)
TOOLCHAINS = {
    "pip": "python-node", "poetry": "python-node", "npm": "python-node", "yarn": "python-node",
    "go": "go", "maven": "maven", "cargo": "rust", "composer": "php", "bundler": "ruby", "nuget": "dotnet",
    "meteor": "meteor",
}
# The only values the fix-job runner accepts from its environment (codebuild-review.md Finding 3): whoever can call
# StartBuild can override build env vars, and SANDBOX_NETWORK=bridge would give gate containers a direct route out
# (including to the credentials endpoint). The network/proxy are created by scripts/sandbox_net.sh with these names.
ALLOWED_NETWORKS = frozenset({"remediation-sandbox"})
ALLOWED_PROXY_URLS = frozenset({"http://egress-proxy:3128"})
SANDBOX_UID = 10001       # the toolchain images' `runner` user; the job runner process runs as this uid too


class SandboxConfigError(RuntimeError):
    """No Docker sandbox can be built (missing config or an ecosystem without a toolchain image). Deliberately NOT a
    TypeError: pipeline._make_sandbox retries a TypeError with a different signature."""


class PullingDockerSandbox(DockerSandbox):
    """A DockerSandbox whose image check pulls the image when the daemon does not have it yet: the CodeBuild daemon
    starts empty, and the ecosystems' missing_tool() checks image_exists() before any `docker run` would pull."""

    def image_exists(self) -> bool:
        if super().image_exists():
            return True
        return subprocess.run(["docker", "pull", "-q", self.image], capture_output=True).returncode == 0  # nosec B603 B607


def strict_docker_factory(image_repo: str, tag: str, proxy_url: str, network: str = "remediation-sandbox",
                          uid: int | None = None):
    for k, v in {"TOOLCHAIN_IMAGE_REPO": image_repo, "TOOLCHAIN_TAG": tag, "SANDBOX_PROXY_URL": proxy_url,
                 "SANDBOX_NETWORK": network}.items():
        if not v:
            raise SandboxConfigError(f"{k} is required for the docker job sandbox")

    def factory(home, eco_name: str) -> DockerSandbox:
        key = TOOLCHAINS.get(eco_name)
        if key is None:
            raise SandboxConfigError(f"no toolchain image for ecosystem {eco_name!r}; refusing to run it unsandboxed")
        image = f"{image_repo}:{key}-{tag}"
        if key == "meteor":   # Meteor's warehouse must be writable: a named volume (docker seeds an empty one from the image)
            return PullingDockerSandbox(image, network=network, proxy_url=proxy_url, uid=uid,
                                        mirror_env={"METEOR_WAREHOUSE_DIR": "/opt/meteor"},
                                        volumes=["remediation-meteor-warehouse:/opt/meteor"])
        return PullingDockerSandbox(image, network=network, proxy_url=proxy_url, uid=uid)
    return factory


def factory_from_env(env=None):
    """The job runner's sandbox factory. JOB_SANDBOX must say `docker` explicitly: there is no default and no local
    fallback. SANDBOX_NETWORK / SANDBOX_PROXY_URL are pinned to the allowlists above in every profile (the runner
    exists only for the CodeBuild fix job, so there is no non-prod variant to loosen it for)."""
    env = os.environ if env is None else env
    mode = env.get("JOB_SANDBOX", "")
    if mode != "docker":
        raise SandboxConfigError(f"JOB_SANDBOX must be 'docker' for the fix-job runner (got {mode!r})")
    network, proxy = env.get("SANDBOX_NETWORK", "remediation-sandbox"), env.get("SANDBOX_PROXY_URL", "")
    if network not in ALLOWED_NETWORKS:
        raise SandboxConfigError(f"SANDBOX_NETWORK {network!r} is not an allowed sandbox network")
    if proxy and proxy not in ALLOWED_PROXY_URLS:
        raise SandboxConfigError(f"SANDBOX_PROXY_URL {proxy!r} is not the allowed egress proxy")
    return strict_docker_factory(env.get("TOOLCHAIN_IMAGE_REPO", ""), env.get("TOOLCHAIN_TAG", ""), proxy, network)
