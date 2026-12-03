# The backend: ONE container-image Lambda (docker/Dockerfile.lambda, handler remediation.lambda_entry.handler) serving
# the Workbench API + UI routes and the MCP server (/mcp) behind API Gateway (apigw.tf) behind CloudFront
# (cloudfront.tf). No VPC: it talks only to DynamoDB, Secrets Manager, Cognito (JWKS/token/userinfo) and GitHub.
#
# TWO-PHASE FIRST APPLY (Lambda refuses an image URI that does not exist yet):
#   1. terraform apply -target=aws_ecr_repository.app -target=aws_ecr_lifecycle_policy.app -var image_tag=none
#      (image_tag is required by validation even though phase 1 creates no function)
#   2. docker build -f docker/Dockerfile.lambda -t <ecr_repository_url>:<tag> . && docker push <...>:<tag>
#   3. terraform apply -var image_tag=<tag>
#
# The background worker (same image, command remediation.lambda_worker.handler) and its schedules are in worker.tf.
# It only reaps, sweeps, claims jobs and starts CodeBuild builds; fix jobs never execute in Lambda (codebuild.tf).

############ Image registry ############
resource "aws_ecr_repository" "app" {
  name                 = local.p
  image_tag_mutability = "MUTABLE" # MVP convenience; pin by digest via image_tag for anything real
  image_scanning_configuration { scan_on_push = true }
}

resource "aws_ecr_lifecycle_policy" "app" {
  repository = aws_ecr_repository.app.name
  policy = jsonencode({ rules = [{
    rulePriority = 1, description = "keep last 10 images"
    selection    = { tagStatus = "any", countType = "imageCountMoreThan", countNumber = 10 }
    action       = { type = "expire" }
  }] })
}

# Lambda pulls the image with its service principal, limited to functions of this app in this account.
resource "aws_ecr_repository_policy" "lambda_pull" {
  repository = aws_ecr_repository.app.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "LambdaPull"
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]
      Condition = { StringLike = { "aws:sourceArn" = "arn:aws:lambda:${var.region}:${var.account_id}:function:${local.p}-*" } }
    }]
  })
}

############ Logs ############
resource "aws_cloudwatch_log_group" "api" {
  name              = "/aws/lambda/${local.p}-api"
  retention_in_days = 14
}

############ IAM: exactly what the app's storage port, secret provider and logging call ############
data "aws_iam_policy_document" "lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "api" {
  name               = "${local.p}-api"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

locals {
  table_arns = [for t in aws_dynamodb_table.app : t.arn]
  # Secrets the app reads by name: this module's app secrets, plus the per-tenant GitHub webhook secrets
  # (secrets.tenant_secret_name -> remediation/tenants/<tenant>/github_webhook, created out-of-band per tenant).
  # Secrets Manager appends "-XXXXXX" to every ARN. Narrowed to the one purpose the code reads (api/app.py:
  # github_webhook); the tenant segment stays a wildcard because tenants are created at runtime (one shared role).
  readable_secret_arns = concat(
    [for s in aws_secretsmanager_secret.app : s.arn],
    ["arn:aws:secretsmanager:${var.region}:${var.account_id}:secret:remediation/tenants/*/github_webhook-??????"],
    var.enable_github_scm ? ["arn:aws:secretsmanager:${var.region}:${var.account_id}:secret:github_token-??????"] : [],
  )
}

data "aws_iam_policy_document" "api" {
  # store/dynamo_items.py calls GetItem, Query, PutItem, UpdateItem, DeleteItem, TransactGetItems and
  # TransactWriteItems. Transactions are authorised per item: TransactGetItems needs GetItem, TransactWriteItems needs
  # Put/Update/DeleteItem and ConditionCheckItem (its Check actions). No Scan, no Batch*, no table management.
  statement {
    sid = "AppTables"
    actions = [
      "dynamodb:GetItem",
      "dynamodb:Query",
      "dynamodb:PutItem",
      "dynamodb:UpdateItem",
      "dynamodb:DeleteItem",
      "dynamodb:ConditionCheckItem",
    ]
    resources = concat(local.table_arns, [for a in local.table_arns : "${a}/index/*"])
  }
  statement {
    sid       = "AppSecrets"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = local.readable_secret_arns
  }
  # Repository-connection tokens (connections.py / secrets.scm_secret_name): one secret per connection at
  # remediation/tenants/<tenant>/scm/<connection>, created (tagged), replaced, read when opening a PR, and deleted
  # immediately on disconnect - by the API Lambda only. ONLY this prefix: the trailing * also covers the "-XXXXXX"
  # suffix Secrets Manager appends. The CodeBuild fix-job role gets nothing here (Ruling 31: credentials never enter
  # the build; private-repo fix jobs are out of scope and refused with a 409).
  statement {
    sid = "ScmConnectionTokens"
    actions = [
      "secretsmanager:CreateSecret",
      "secretsmanager:TagResource",
      "secretsmanager:PutSecretValue",
      "secretsmanager:GetSecretValue",
      "secretsmanager:DescribeSecret",
      "secretsmanager:DeleteSecret",
    ]
    resources = ["arn:aws:secretsmanager:${var.region}:${var.account_id}:secret:remediation/tenants/*/scm/*"]
  }
  # Secrets use the AWS-managed aws/secretsmanager key (no kms grant needed). The S3+KMS blob store is NOT wired
  # (BLOB_BUCKET unset): no S3/KMS grants until a bucket and CMK exist.
  statement {
    sid       = "Logs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.api.arn}:log-stream:*"]
  }
}

resource "aws_iam_role_policy" "api" {
  name   = "app"
  role   = aws_iam_role.api.id
  policy = data.aws_iam_policy_document.api.json
}

############ Function ############
resource "aws_iam_role_policy" "api_scan_self" {
  name = "scan-self-invoke"
  role = aws_iam_role.api.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "lambda:InvokeFunction", Resource = "arn:aws:lambda:${var.region}:${var.account_id}:function:${local.p}-api" }]
  })
}

resource "aws_lambda_function" "api" {
  function_name = "${local.p}-api"
  role          = aws_iam_role.api.arn
  package_type  = "Image"
  image_uri     = "${aws_ecr_repository.app.repository_url}:${var.image_tag}"
  architectures = ["x86_64"] # match the build host; switch to arm64 (cheaper) only with an arm64 image
  memory_size   = var.lambda_memory_mb
  ephemeral_storage {
    size = 4096 # MB: scans clone the connected repo into /tmp; a big working tree overflowed the 512 MB default
  }
  timeout = 120 # HTTP requests are still cut at 30 s by API Gateway; the extra time is for background scans (async self-invoke)

  logging_config {
    log_format = "Text" # the app already writes JSON lines (obs.JsonFormatter)
    log_group  = aws_cloudwatch_log_group.api.name
  }

  environment {
    variables = merge(local.private_env, local.private_api_env, {
      PROFILE           = "prod"
      LOG_LEVEL         = "INFO"
      REMEDIATION_STORE = "dynamodb"
      ARACHNE_ENV       = var.arachne_env
      SECRET_PROVIDER   = "aws"

      ACCOUNT_SALT_SECRET      = local.secret_name.account_identity_salt
      SESSION_STATE_KEY_SECRET = local.secret_name.session_state_key
      OIDC_CLIENT_SECRET_NAME  = local.secret_name.oidc_client_secret
      # GitHub OAuth App for "Continue with GitHub" (read via the AppSecrets grant; "not-configured" = feature off)
      GITHUB_OAUTH_CLIENT_ID_SECRET_NAME     = local.secret_name.github_oauth_client_id
      GITHUB_OAUTH_CLIENT_SECRET_SECRET_NAME = local.secret_name.github_oauth_client_secret
      # GitLab OAuth application for "Continue with GitLab" (gitlab.com only; "not-configured" = feature off)
      GITLAB_OAUTH_CLIENT_ID_SECRET_NAME     = local.secret_name.gitlab_oauth_client_id
      GITLAB_OAUTH_CLIENT_SECRET_SECRET_NAME = local.secret_name.gitlab_oauth_client_secret
      # Bitbucket OAuth consumer for "Continue with Bitbucket" (Bitbucket Cloud only; "not-configured" = feature off)
      BITBUCKET_OAUTH_CLIENT_ID_SECRET_NAME     = local.secret_name.bitbucket_oauth_client_id
      BITBUCKET_OAUTH_CLIENT_SECRET_SECRET_NAME = local.secret_name.bitbucket_oauth_client_secret
      ORIGIN_VERIFY_SECRET_NAME                 = local.secret_name.origin_verify
      BILLING_PROVIDER                          = "none" # payments off; the placeholder provider is refused under PROFILE=prod

      PUBLIC_URL         = local.public_url
      OAUTH_AUDIENCE     = local.public_url
      OIDC_ISSUER        = local.oidc_issuer
      OIDC_JWKS_URI      = local.oidc_jwks_uri
      OIDC_CLIENT_ID     = aws_cognito_user_pool_client.web.id
      OIDC_AUTHORIZE_URL = local.oidc_authorize_url
      OIDC_TOKEN_URL     = local.oidc_token_url
      OIDC_USERINFO_URL  = local.oidc_userinfo_url

      # MCP is served at <site>/mcp, which is also its OAuth resource identifier (cognito.tf resource server)
      MCP_PUBLIC_URL     = "${local.public_url}/mcp"
      MCP_AUDIENCE       = aws_cognito_resource_server.mcp.identifier
      MCP_RESOURCE_SCOPE = local.mcp_resource_scope

      # the daily synced advisory feed (advisories.tf): loaded on top of the bundled set, manifest re-checked hourly
      ADVISORY_BUCKET          = aws_s3_bucket.advisories.bucket
      REGISTRY_MODE            = "public" # no mirror host in the serverless stack
      ADVISORY_REFRESH_SECONDS = tostring(var.advisory_refresh_seconds)

      SCAN_FUNCTION_NAME = "${local.p}-api" # background scans invoke this function asynchronously
      LLM_PROVIDER       = "mock"
      SCM                = var.enable_github_scm ? "github" : "local"
      # GitHubGuard: writes only to this one repo; GITHUB_LIVE_WRITES=1 turns dry-run off (demo: real PRs)
      GITHUB_ALLOWED_REPO = var.github_allowed_repo
      GITHUB_LIVE_WRITES  = var.enable_github_scm ? "1" : "0"
    })
  }

  depends_on = [aws_iam_role_policy.api, aws_iam_role_policy.api_advisories, aws_ecr_repository_policy.lambda_pull]
}
