# Toolchain image for ONE ecosystem. Runs as an unprivileged user; no cloud/git credentials; egress only through the allowlisting proxy (HTTP(S)_PROXY).
# Meant to run later as an on-demand Fargate task (scale to zero). Pin the base by digest in CI (see IMAGES.lock written by build.sh).
# Meteor is installed via its official npm installer (no curl|sh).
FROM node:22-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends git python3 build-essential ca-certificates && rm -rf /var/lib/apt/lists/*
RUN npm install -g meteor@3.0.4 --foreground-script && cp -a /root/.meteor /opt/meteor && chmod -R a+rX /opt/meteor
ENV PATH=/opt/meteor:$PATH METEOR_WAREHOUSE_DIR=/opt/meteor
RUN useradd -u 10001 -m runner && mkdir -p /work && chown runner /work
USER 10001
WORKDIR /work
