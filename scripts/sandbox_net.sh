#!/bin/sh
# Local egress-limited sandbox network: an --internal docker network (no route out) + an allowlisting proxy container that is the only way out.
# usage: scripts/sandbox_net.sh up|down        (ALLOW=comma,separated,hosts to override)
set -e
NET=remediation-sandbox; PROXY=egress-proxy
ALLOW=${ALLOW:-repo1.maven.org,repo.maven.apache.org,crates.io,static.crates.io,index.crates.io,packagist.org,repo.packagist.org,github.com,api.github.com,codeload.github.com,rubygems.org,index.rubygems.org,api.nuget.org,nuget.org,registry.npmjs.org,proxy.golang.org,sum.golang.org,pypi.org,files.pythonhosted.org,packages.meteor.com,warehouse.meteor.com,static-meteor.netdna-ssl.com}
case "$1" in
up)
  docker network inspect $NET >/dev/null 2>&1 || docker network create --internal $NET >/dev/null
  docker rm -f $PROXY >/dev/null 2>&1 || true
  docker run -d --name $PROXY --network bridge --read-only --cap-drop ALL --security-opt no-new-privileges \
    -v "$(cd "$(dirname "$0")/.." && pwd)/remediation-framework/src:/src:ro" -e PYTHONPATH=/src -e PYTHONDONTWRITEBYTECODE=1 \
    python:3.13-slim-bookworm python -m remediation.egress_proxy --allow "$ALLOW" --port 3128 >/dev/null
  docker network connect $NET $PROXY
  echo "sandbox network up: containers on '$NET' reach only [$ALLOW] via http://$PROXY:3128" ;;
down) docker rm -f $PROXY >/dev/null 2>&1 || true; docker network rm $NET >/dev/null 2>&1 || true; echo down ;;
*) echo "usage: $0 up|down"; exit 1 ;;
esac
