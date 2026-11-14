# Amplify Hosting for the static UI only (public page, /app shell, /static/app.css), decoupled from FastAPI.
# No build tool: the build copies the two pages and the whole static/ tree (app.css, landing.css, arachne3d.js,
# vendor/three/*) into the layout the pages reference by absolute path. The repo-root amplify.yml mirrors this spec and
# takes precedence on a push, so the two must stay in step.
# Served to users only through CloudFront on var.domain_name (cloudfront.tf), which sends /api, /auth, /v1, /mcp,
# /webhooks, /.well-known, /healthz, /readyz and /app (FastAPI's session-gated shell) to the API Lambda. On Amplify's
# own *.amplifyapp.com host the pages' same-origin API calls still 404: use the site URL.
#
# MANUAL STEP (Terraform cannot do it): install the Amplify GitHub App for this region on the repo owner's account,
#   https://github.com/apps/aws-amplify-us-east-1/installations/new  (All repos, or select remediation-ai)
# then pass a GitHub PAT as TF_VAR_github_access_token at apply time. Amplify uses the token once to bind the app;
# AWS does not store it, but Terraform state does. Without the token the app is created unconnected and the repo
# must be connected from the Amplify console instead.
locals {
  ui_src = "remediation-framework/src/remediation/api/web"
}

resource "aws_amplify_app" "ui" {
  name     = "${local.p}-ui"
  platform = "WEB" # static hosting, no SSR compute

  repository   = var.github_access_token == null ? null : var.amplify_repository
  access_token = var.github_access_token

  enable_branch_auto_build    = true
  enable_auto_branch_creation = false

  build_spec = <<-YAML
    version: 1
    frontend:
      phases:
        build:
          commands:
            - rm -rf dist && mkdir -p dist/app dist/static
            - cp ${local.ui_src}/public/index.html dist/index.html
            - cp ${local.ui_src}/app/index.html dist/app/index.html
            - cp -R ${local.ui_src}/static/. dist/static/
      artifacts:
        baseDirectory: dist
        files:
          - '**/*'
  YAML

  # "/app" (no slash) is what the UI links to; serve the shell without a redirect. Deliberately NO SPA catch-all:
  # it would answer the UI's /api, /auth and /v1 fetches with 200 + HTML instead of an honest 404.
  custom_rule {
    source = "/app"
    target = "/app/index.html"
    status = "200"
  }

  custom_headers = <<-YAML
    customHeaders:
      - pattern: '**/*'
        headers:
          - key: Strict-Transport-Security
            value: max-age=31536000; includeSubDomains
          - key: X-Content-Type-Options
            value: nosniff
          - key: X-Frame-Options
            value: DENY
          - key: Referrer-Policy
            value: strict-origin-when-cross-origin
  YAML
}

resource "aws_amplify_branch" "ui" {
  app_id            = aws_amplify_app.ui.id
  branch_name       = var.amplify_branch
  stage             = "PRODUCTION"
  enable_auto_build = true
}
