#!/bin/sh
# Local egress-limited sandbox network: an --internal docker network (no route out) + an allowlisting proxy container that is the only way out.
# usage: scripts/sandbox_net.sh up|down        (ALLOW=comma,separated,hosts to override)
# PROXY_IMAGE / PROXY_SRC override the proxy's image and the remediation source it runs (CodeBuild fix job: the
# python-node toolchain image from ECR and /app/remediation-framework/src, so nothing is pulled from Docker Hub).
set -e
NET=remediation-sandbox; PROXY=egress-proxy
PROXY_IMAGE=${PROXY_IMAGE:-python:3.13-slim-bookworm}
PROXY_SRC=${PROXY_SRC:-$(cd "$(dirname "$0")/.." && pwd)/remediation-framework/src}
# ALLOW is matched EXACTLY (egress_proxy.host_allowed): list every host a registry redirects to.
# github.com / codeload.github.com: git dependencies (npm, Go without GOPROXY, Cargo, Bundler). api.github.com stays:
# Composer's dist URLs for GitHub-hosted packages are https://api.github.com/repos/<o>/<r>/zipball/<ref> (redirect to
# codeload). Accepted residual risk (codebuild-review.md Finding 2): any allowed host with a write API (git push,
# npm/crates/rubygems/NuGet publish, the GitHub API) can carry the work tree out for a script holding its own token;
# a hostname allowlist cannot prevent that.
ALLOW=${ALLOW:-repo1.maven.org,repo.maven.apache.org,crates.io,static.crates.io,index.crates.io,packagist.org,repo.packagist.org,github.com,api.github.com,codeload.github.com,rubygems.org,index.rubygems.org,api.nuget.org,nuget.org,registry.npmjs.org,proxy.golang.org,sum.golang.org,pypi.org,files.pythonhosted.org,packages.meteor.com,warehouse.meteor.com,static-meteor.netdna-ssl.com}
case "$1" in
up)
  docker network inspect $NET >/dev/null 2>&1 || docker network create --internal $NET >/dev/null
  docker rm -f $PROXY >/dev/null 2>&1 || true
  docker run -d --name $PROXY --network bridge --read-only --cap-drop ALL --security-opt no-new-privileges \
    -v "$PROXY_SRC:/src:ro" -e PYTHONPATH=/src -e PYTHONDONTWRITEBYTECODE=1 \
    "$PROXY_IMAGE" python -m remediation.egress_proxy --allow "$ALLOW" --port 3128 >/dev/null
  docker network connect $NET $PROXY
  echo "sandbox network up: containers on '$NET' reach only [$ALLOW] via http://$PROXY:3128" ;;
down) docker rm -f $PROXY >/dev/null 2>&1 || true; docker network rm $NET >/dev/null 2>&1 || true; echo down ;;
*) echo "usage: $0 up|down"; exit 1 ;;
esac
