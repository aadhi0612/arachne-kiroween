#!/usr/bin/env bash
# Redeploy the static UI (landing, /simulator, /app shell, docs, static/) to the Kiroween Amplify app from LOCAL files.
# Stack = infra/kiroween (Terraform, own state key arachne/kiroween):
#   Amplify app arachne-kiro-ui (manual deploys, branch production-grade) <- CloudFront E39FR3IKOFCMXZ (same API Gateway origin and
#   behaviours, own API Gateway/Lambda/Cognito/DynamoDB) <- Route 53 parent zone withaadhi.com (kiroween A record + validation)
#   ACM cert (us-east-1) for kiroween.withaadhi.com. Run from the repo root with AWS credentials.
set -euo pipefail
PY=${PY:-$( [ -x .venv/bin/python ] && echo .venv/bin/python || echo python3 )}
APP=${APP:-d6v75htgk2fjn}; DIST=${DIST:-E39FR3IKOFCMXZ}; BR=${BR:-production-grade}; R=us-east-1
U=remediation-framework/src/remediation/api/web
PYTHONPATH=remediation-framework/src $PY scripts/docs_site/build.py && PYTHONPATH=remediation-framework/src $PY scripts/web_build.py
B=$(mktemp -d); mkdir -p "$B/app" "$B/simulator" "$B/static" "$B/docs"
cp $U/public/index.html "$B/index.html"; cp $U/public/simulator.html "$B/simulator/index.html"; cp $U/app/index.html "$B/app/index.html"
cp -R $U/static/. "$B/static/"; cp -R $U/docs/. "$B/docs/"; (cd "$B" && zip -qr ../ui.zip .)
J=$(aws amplify create-deployment --region $R --app-id "$APP" --branch-name "$BR")
curl -sf -T "$B/../ui.zip" -H "Content-Type: application/zip" "$(echo "$J" | $PY -c 'import sys,json;print(json.load(sys.stdin)["zipUploadUrl"])')"
aws amplify start-deployment --region $R --app-id "$APP" --branch-name "$BR" --job-id "$(echo "$J" | $PY -c 'import sys,json;print(json.load(sys.stdin)["jobId"])')"
aws cloudfront create-invalidation --distribution-id "$DIST" --paths '/*' >/dev/null && echo "deploy started; invalidation sent"
