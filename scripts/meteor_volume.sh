#!/bin/sh
# One-off: seed a writable named volume with the Meteor warehouse baked into the toolchain image (Meteor needs to write package metadata).
set -e
docker volume inspect remediation-meteor-warehouse >/dev/null 2>&1 || docker volume create remediation-meteor-warehouse >/dev/null
docker run --rm --user 0 -v remediation-meteor-warehouse:/opt/meteor remediation-toolchain-meteor:local sh -c 'chmod -R a+rwX /opt/meteor'
echo "meteor warehouse volume ready"
