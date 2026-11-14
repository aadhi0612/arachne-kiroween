# Toolchain image for pip, poetry, npm and yarn jobs (the CodeBuild fix job's strict Docker sandbox, job_sandbox.py).
# Runs as an unprivileged user; no cloud/git credentials; egress only through the allowlisting proxy (HTTP(S)_PROXY).
# SAME base as docker/Dockerfile.codebuild: the pip/poetry adapters run `sys.executable -m venv` / `-m pytest` inside
# the sandbox, so the orchestrator's interpreter path (/usr/local/bin/python) must exist here. Pin by digest in CI.
FROM python:3.13-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends nodejs npm git ca-certificates && rm -rf /var/lib/apt/lists/* \
 && npm install -g yarn@1.22.22 && npm cache clean --force \
 && pip install --no-cache-dir pytest==8.3.4 poetry==1.8.5
RUN useradd -u 10001 -m runner && mkdir -p /work && chown runner /work
USER 10001
WORKDIR /work
