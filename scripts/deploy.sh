#!/usr/bin/env bash
# Review-first deploy helper. DEFAULT = plan only. Nothing is applied unless you pass --apply AND type the account id.
# This repo's authors did NOT run it. Usage: scripts/deploy.sh [--apply] -var-file=prod.tfvars
set -euo pipefail
cd "$(dirname "$0")/../infra/terraform"
APPLY=0; ARGS=()
for a in "$@"; do [ "$a" = "--apply" ] && APPLY=1 || ARGS+=("$a"); done
command -v terraform >/dev/null || { echo "terraform not found"; exit 1; }
ACCOUNT=$(aws sts get-caller-identity --query Account --output text)   # read-only identity check
echo "Target AWS account: $ACCOUNT   region: ${AWS_REGION:-${AWS_DEFAULT_REGION:-unset}}"
terraform init -input=false
terraform validate
terraform plan -input=false -out=tfplan "${ARGS[@]}"
if [ "$APPLY" -ne 1 ]; then echo "Plan written to infra/terraform/tfplan. Review it, then re-run with --apply."; exit 0; fi
read -r -p "Type the account id ($ACCOUNT) to apply the reviewed plan: " CONFIRM
[ "$CONFIRM" = "$ACCOUNT" ] || { echo "mismatch, aborting"; exit 1; }
terraform apply -input=false tfplan
