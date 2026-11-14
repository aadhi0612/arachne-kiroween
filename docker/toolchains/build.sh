#!/bin/sh
# Builds the toolchain images locally and records their digests in IMAGES.lock. Usage: docker/toolchains/build.sh [python-node go maven rust php ruby dotnet meteor]
set -e
cd "$(dirname "$0")"
for e in ${@:-python-node go maven rust php ruby dotnet meteor}; do
  docker build -q -f $e.Dockerfile -t remediation-toolchain-$e:local . >/dev/null
  echo "$e $(docker image inspect remediation-toolchain-$e:local --format '{{.Id}}')" >> IMAGES.lock.tmp
  echo "built remediation-toolchain-$e:local"
done
mv IMAGES.lock.tmp IMAGES.lock
