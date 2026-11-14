# Toolchain image for Go jobs (the CodeBuild fix job's strict Docker sandbox, job_sandbox.py). Runs as an unprivileged
# user; no cloud/git credentials; egress only through the allowlisting proxy (HTTP(S)_PROXY). Pin by digest in CI.
FROM golang:1.23-bookworm
RUN useradd -u 10001 -m runner && mkdir -p /work && chown runner /work
USER 10001
WORKDIR /work
