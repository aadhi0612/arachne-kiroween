# Fix jobs run in CodeBuild, one build per job (spec 4.3; Appendix C: never in Lambda, which cannot restrict which
# package registries a job reaches). Flow:
#   dispatcher Lambda (remediation.lambda_worker -> remediation.dispatcher): reap, claim a job under a fresh lease
#     owner, codebuild:StartBuild with TENANT_ID / JOB_ID / LEASE_OWNER overrides, return. It never runs the job.
#   this project (docker/Dockerfile.codebuild, buildspec/fix-job.yml): privileged build, starts its own dockerd, brings
#     up the --internal sandbox network + allowlisting egress proxy, then `remediation.codebuild_job` as uid 10001 runs
#     the pipeline with a strict DockerSandbox factory and writes the result through the storage ports (DynamoDB).
# No VPC/NAT: the build container keeps normal egress (ECR, DynamoDB, GitHub clone); the toolchain containers have no
# route out except the proxy. NOT WIRED YET: the dispatcher function + schedule are a later task (role below); it
# must set FIX_JOB_PROJECT = aws_codebuild_project.fix_job.name and FIX_JOB_MAX_BUILDS = var.fix_job_concurrency.
#
# Images (push BEFORE the first build; the project itself can be created without them):
#   docker build -f docker/Dockerfile.codebuild -t <fix_job_runner_repository_url>:<tag> . && docker push ...
#   for t in python-node go maven rust php ruby dotnet meteor; do
#     docker build -f docker/toolchains/$t.Dockerfile -t <toolchains_repository_url>:$t-<toolchain_tag> docker/toolchains
#     docker push <toolchains_repository_url>:$t-<toolchain_tag>; done

locals {
  fix_job_project = "${local.p}-fix-job"
  job_image_tag   = coalesce(var.job_image_tag, var.image_tag)
}

############ Image registries ############
resource "aws_ecr_repository" "job_runner" {
  name                 = "${local.p}-job-runner"
  image_tag_mutability = "MUTABLE" # MVP convenience, as the app repo
  image_scanning_configuration { scan_on_push = true }
}

resource "aws_ecr_repository" "toolchains" {
  name                 = "${local.p}-toolchains"
  image_tag_mutability = "MUTABLE"
  image_scanning_configuration { scan_on_push = true }
}

resource "aws_ecr_lifecycle_policy" "job_images" {
  for_each   = { runner = aws_ecr_repository.job_runner.name, toolchains = aws_ecr_repository.toolchains.name }
  repository = each.value
  policy = jsonencode({ rules = [{
    rulePriority = 1, description = "keep last 30 images (8 toolchains per release)"
    selection    = { tagStatus = "any", countType = "imageCountMoreThan", countNumber = 30 }
    action       = { type = "expire" }
  }] })
}

############ Logs ############
resource "aws_cloudwatch_log_group" "fix_job" {
  name              = "/aws/codebuild/${local.fix_job_project}"
  retention_in_days = 14
}

resource "aws_cloudwatch_log_group" "dispatcher" {
  name              = "/aws/lambda/${local.p}-dispatcher"
  retention_in_days = 14
}

############ IAM: the fix-job build ############
data "aws_iam_policy_document" "codebuild_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["codebuild.amazonaws.com"]
    }
    condition { # confused deputy: only builds of this account's fix-job project
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = ["arn:aws:codebuild:${var.region}:${var.account_id}:project/${local.fix_job_project}"]
    }
  }
}

resource "aws_iam_role" "fix_job" {
  name               = "${local.p}-fix-job"
  assume_role_policy = data.aws_iam_policy_document.codebuild_assume.json
}

locals {
  # build_service under PROFILE=prod reads only the identity-hash salt. Not github_token: execute_job's checkout passes
  # no token provider (unauthenticated clone of public repos; private-repo checkout is a follow-up that adds it back).
  # Not the session key, OIDC client, origin-verify or webhook secrets.
  fix_job_secret_arns = [aws_secretsmanager_secret.app["account_identity_salt"].arn]
}

data "aws_iam_policy_document" "fix_job" {
  # INTERIM NARROWING (codebuild-review.md Finding 1 stop-gap; Ruling 31): still ONE role for every tenant's jobs, so
  # it is not tenant isolation, and real multi-tenant launch is blocked on the per-job tenant-scoped credential task.
  # Granted = exactly what the build's job path calls, traced on every outcome by tests/test_codebuild_dispatch.py
  # (test_build_store_calls_fit_the_fix_job_policy): job get/heartbeat/complete/fail/events, project read, approvals
  # insert, tenant `running` counter (all main `T#<tenant>`), and the usage settle / release (ledger `U#E#` email,
  # `U#I#` identity and `U#P#` pair partitions). No audit, billing or advisories table (VulnStore is loaded from the KB
  # on disk), no index and no Query (every read is a base-key Get), no DeleteItem, no Scan/Batch.
  # LeadingKeys excludes A#, EMAIL#, IDENT#, SESS#, TOMB#, INVTOK#, PAT#: no sessions, identities or account items.
  # dynamodb:LeadingKeys with StringLike wildcards is UNVERIFIED (spec 3.2): run the IAM policy simulator before relying on it.
  # FIX_JOB_TABLE_ACTIONS_BEGIN
  statement {
    sid = "JobTenantItems"
    actions = [
      "dynamodb:GetItem",
      "dynamodb:PutItem",
      "dynamodb:UpdateItem",
      "dynamodb:ConditionCheckItem",
    ]
    resources = [aws_dynamodb_table.app["main"].arn]
    condition {
      test     = "ForAllValues:StringLike"
      variable = "dynamodb:LeadingKeys"
      values   = ["T#*"]
    }
  }
  statement {
    sid = "JobUsageLedger"
    actions = [
      "dynamodb:GetItem",
      "dynamodb:PutItem",
      "dynamodb:UpdateItem",
    ]
    resources = [aws_dynamodb_table.app["ledger"].arn]
    condition {
      test     = "ForAllValues:StringLike"
      variable = "dynamodb:LeadingKeys"
      values   = ["U#E#*", "U#I#*", "U#P#*"]
    }
  }
  # FIX_JOB_TABLE_ACTIONS_END
  statement {
    sid       = "AppSecrets"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = local.fix_job_secret_arns
  }
  statement {
    sid       = "EcrToken" # GetAuthorizationToken has no resource-level permissions
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"]
  }
  statement {
    sid       = "EcrPull" # the build image (service-role pull) and the toolchain images (in-build docker pull)
    actions   = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"]
    resources = [aws_ecr_repository.job_runner.arn, aws_ecr_repository.toolchains.arn]
  }
  statement {
    sid       = "Logs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.fix_job.arn}:log-stream:*"]
  }
}

# Read-only access to the synced advisory feed (the sync Lambda is the only writer).
data "aws_iam_policy_document" "fix_job_advisories" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.advisories.arn}/*"]
  }
  statement {
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.advisories.arn]
  }
}

resource "aws_iam_role_policy" "fix_job_advisories" {
  name   = "advisory-feed-read"
  role   = aws_iam_role.fix_job.id
  policy = data.aws_iam_policy_document.fix_job_advisories.json
}

resource "aws_iam_role_policy" "fix_job" {
  name   = "fix-job"
  role   = aws_iam_role.fix_job.id
  policy = data.aws_iam_policy_document.fix_job.json
}

############ The project ############
resource "aws_codebuild_project" "fix_job" {
  name          = local.fix_job_project
  description   = "One remediation fix job per build (DockerSandbox + allowlisting egress proxy)"
  service_role  = aws_iam_role.fix_job.arn
  build_timeout = 40 # minutes; the pipeline's own wall-clock budget is 30
  # Shorter than the dispatcher's 15-minute claim lease: a build still queued when the lease would expire is dropped
  # by CodeBuild instead of starting after the reaper has requeued (and maybe re-dispatched) the job. A late build
  # would be a no-op anyway (codebuild_job checks it still holds the lease).
  queued_timeout         = 10
  concurrent_build_limit = var.fix_job_concurrency

  source {
    type      = "NO_SOURCE"
    buildspec = file("${path.module}/buildspec/fix-job.yml")
  }

  artifacts { type = "NO_ARTIFACTS" }

  environment {
    type                        = "LINUX_CONTAINER"
    compute_type                = var.fix_job_compute_type
    image                       = "${aws_ecr_repository.job_runner.repository_url}:${local.job_image_tag}"
    image_pull_credentials_type = "SERVICE_ROLE"
    privileged_mode             = true # the build runs its own dockerd for the sandbox containers

    dynamic "environment_variable" {
      for_each = merge(local.private_env, {
        PROFILE              = "prod"
        LOG_LEVEL            = "INFO"
        REMEDIATION_STORE    = "dynamodb"
        ARACHNE_ENV          = var.arachne_env
        SECRET_PROVIDER      = "aws"
        ACCOUNT_SALT_SECRET  = local.secret_name.account_identity_salt
        BILLING_PROVIDER     = "none"
        LLM_PROVIDER         = "mock"
        SCM                  = var.enable_github_scm ? "github" : "local"
        JOB_SANDBOX          = "docker" # mandatory: remediation.codebuild_job exits 2 without it (no local fallback)
        TOOLCHAIN_IMAGE_REPO = aws_ecr_repository.toolchains.repository_url
        TOOLCHAIN_TAG        = var.toolchain_tag
        SANDBOX_NETWORK      = "remediation-sandbox"
        SANDBOX_PROXY_URL    = "http://egress-proxy:3128"
        JOB_REGISTRIES       = "public"
        LEASE_SECONDS        = "300"
        ADVISORY_BUCKET      = aws_s3_bucket.advisories.bucket # fix jobs resolve against the same synced feed as scans
      })
      content {
        name  = environment_variable.key
        value = environment_variable.value
      }
    }
  }

  logs_config {
    cloudwatch_logs {
      group_name = aws_cloudwatch_log_group.fix_job.name
    }
    s3_logs { status = "DISABLED" }
  }

  depends_on = [aws_iam_role_policy.fix_job]
}

############ IAM: the dispatcher Lambda (function + schedule: later task) ############
resource "aws_iam_role" "dispatcher" {
  name               = "${local.p}-dispatcher"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "dispatcher" {
  # reap (job leases, usage reservations, billing sweep) and claim: the queue, ledger and billing items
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
    resources = [aws_secretsmanager_secret.app["account_identity_salt"].arn]
  }
  statement {
    sid       = "StartFixJob" # this one project only; no StopBuild/UpdateProject
    actions   = ["codebuild:StartBuild"]
    resources = [aws_codebuild_project.fix_job.arn]
  }
  statement {
    sid       = "FixJobCapacity" # in-flight builds vs FIX_JOB_MAX_BUILDS before claiming (dispatcher.capacity)
    actions   = ["codebuild:ListBuildsForProject", "codebuild:BatchGetBuilds"]
    resources = [aws_codebuild_project.fix_job.arn]
  }
  statement {
    sid       = "Logs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.dispatcher.arn}:log-stream:*"]
  }
}

resource "aws_iam_role_policy" "dispatcher" {
  name   = "dispatcher"
  role   = aws_iam_role.dispatcher.id
  policy = data.aws_iam_policy_document.dispatcher.json
}
