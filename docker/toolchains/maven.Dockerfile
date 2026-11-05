# Toolchain image for ONE ecosystem. Runs as an unprivileged user; no cloud/git credentials; egress only through the allowlisting proxy (HTTP(S)_PROXY).
# Meant to run later as an on-demand Fargate task (scale to zero). Pin the base by digest in CI (see IMAGES.lock written by build.sh).
FROM maven:3.9.9-eclipse-temurin-17
RUN useradd -u 10001 -m runner && mkdir -p /work && chown runner /work
USER 10001
WORKDIR /work
