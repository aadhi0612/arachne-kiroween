# The background worker: ONE container-image Lambda (same image as the API, handler remediation.lambda_worker.handler)
# driven by EventBridge Scheduler. It never runs a fix job (those run in CodeBuild, codebuild.tf). Each schedule passes
# {"units": [...]}; every unit runs in its own try/except (one failing never stops the others; the invocation then
# ends in error so the Lambda Errors metric sees it):
#   tick      rate(1 minute)     reap_jobs + dispatch: expired job leases back to the queue, then claim + StartBuild.
#                                1 minute = the shortest Scheduler rate and the job-start latency users see; a tick
#                                with nothing queued is a few DynamoDB queries (well inside the free tier).
#   reaper    rate(10 minutes)   usage_reaper: stale usage reservations (the ledger's own max age is 40 min, so 10 min
#                                adds at most a quarter to it).
#   billing   cron :15 hourly    billing_sweep: plans past their grace / paid period back to Hatchling (period ends
#                                are day-granular; an hour of lag is invisible).
#   deletions rate(30 minutes)   finish_deletions: account deletions whose cleanup a crash interrupted (the delete
#                                request itself finishes inline; this is only the crash backstop).
#   anchor    cron :05 hourly    audit_anchor: each audit chain head to the blob store (spec 2.7, hourly). SKIPPED
#                                (returns "skipped: no blob store") until BLOB_BUCKET/BLOB_KMS_KEY_ID and the S3/KMS
#                                grants exist: owner decision (Object Lock bucket + CMK).
#   advisory  rate(6 hours)      advisory_sync: OSV bulk + CISA KEV + EPSS + CISA news -> versioned shards + manifest.json (last) in the
#                                advisory bucket (advisories.tf). Skips unchanged sources by ETag; a failing source keeps its
#                                last good shard. Minutes, not seconds: see the timeout/memory note on the function.
#
# Overlap: reserved concurrency 1 (var.worker_reserved_concurrency) serialises every unit. That is what guards the
# dispatcher's capacity check (read in-flight builds, then StartBuild): two concurrent dispatchers could both see one
# free slot, and the over-limit StartBuild would be rejected and cost that job an attempt. The sweeps do not depend on
# it: each item move is a conditional write that a concurrent copy loses harmlessly (job reap: Eq status/lease_until/
# lease_owner/attempts with a per-run token; ledger reap: per-reservation conditional transaction; billing expire:
# per-account conditional transaction on the re-read subscription; finish_deletions: per-unit conditions + marker
# removal under Eq(GSI1PK), audit at-least-once; anchor: the same key per hour, idempotent). Scheduler invokes asynchronously: an invocation throttled by the
# concurrency cap waits in Lambda's async queue (bounded by the event age below), it is not dropped or duplicated.

locals {
  worker_function = "${local.p}-dispatcher" # log group + ECR pull condition already use this name
  worker_schedules = {
    tick      = { expression = "rate(1 minute)", units = ["reap_jobs", "dispatch"] }
    reaper    = { expression = "rate(10 minutes)", units = ["usage_reaper"] }
    billing   = { expression = "cron(15 * * * ? *)", units = ["billing_sweep"] }
    deletions = { expression = "rate(30 minutes)", units = ["finish_deletions"] }
    anchor    = { expression = "cron(5 * * * ? *)", units = ["audit_anchor"] }
    advisory  = { expression = "rate(6 hours)", units = ["advisory_sync"] }
  }
}

############ IAM ############
# The function runs as aws_iam_role.dispatcher (codebuild.tf): the shared app tables (reap, claim, sweeps, audit),
# the salt secret, StartBuild/ListBuildsForProject/BatchGetBuilds on the fix-job project, and its own log group.
# Ruling 31 (per-job tenant-scoped build credentials) is still OPEN: the build runs on the shared fix-job role.

############ Function ############
resource "aws_lambda_function" "worker" {
  function_name = local.worker_function
  role          = aws_iam_role.dispatcher.arn
  package_type  = "Image"
  image_uri     = "${aws_ecr_repository.app.repository_url}:${var.image_tag}"
  architectures = ["x86_64"]
  memory_size   = var.worker_memory_mb # bootstrap loads the same Service/KB as the API; advisory_sync holds one OSV all.zip in memory
  # A tick is seconds (a dispatch is a claim + StartBuild; it stops claiming with < 10 s left). The 6-hourly advisory_sync
  # downloads and publishes the OSV bulk zips and stops starting new sources when < 45 s remain, so it needs minutes.
  # Reserved concurrency 1 means other invocations queue behind it (async queue, 600 s max age): dispatch is delayed and a queued invocation older than that is dropped (the next tick/hour replaces it).
  timeout                        = var.worker_timeout_seconds
  reserved_concurrent_executions = var.worker_reserved_concurrency

  image_config {
    command = ["remediation.lambda_worker.handler"]
  }

  logging_config {
    log_format = "Text" # the app writes JSON lines
    log_group  = aws_cloudwatch_log_group.dispatcher.name
  }

  environment {
    variables = merge(local.private_worker_env, {
      PROFILE             = "prod"
      LOG_LEVEL           = "INFO"
      REMEDIATION_STORE   = "dynamodb"
      ARACHNE_ENV         = var.arachne_env
      SECRET_PROVIDER     = "aws"
      ACCOUNT_SALT_SECRET = local.secret_name.account_identity_salt
      BILLING_PROVIDER    = "none"
      LLM_PROVIDER        = "mock"
      SCM                 = "local" # the worker never checks out or opens a PR

      FIX_JOB_PROJECT                = aws_codebuild_project.fix_job.name
      FIX_JOB_MAX_BUILDS             = tostring(var.fix_job_concurrency)
      DISPATCH_LEASE_SECONDS         = "900"
      WORKER_MAX_JOBS_PER_INVOCATION = "5"

      ADVISORY_BUCKET = aws_s3_bucket.advisories.bucket
    })
  }

  depends_on = [aws_iam_role_policy.dispatcher, aws_iam_role_policy.dispatcher_advisories, aws_ecr_repository_policy.lambda_pull]
}

# Scheduler invokes asynchronously. A failed pass is not retried (the next tick is the retry); an invocation
# throttled by the reserved concurrency waits at most 10 minutes in the async queue, then is dropped.
resource "aws_lambda_function_event_invoke_config" "worker" {
  function_name                = aws_lambda_function.worker.function_name
  maximum_retry_attempts       = 0
  maximum_event_age_in_seconds = 600
}

############ Schedules (EventBridge Scheduler) ############
data "aws_iam_policy_document" "scheduler_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["scheduler.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [var.account_id]
    }
  }
}

resource "aws_iam_role" "worker_scheduler" {
  name               = "${local.p}-worker-scheduler"
  assume_role_policy = data.aws_iam_policy_document.scheduler_assume.json
}

resource "aws_iam_role_policy" "worker_scheduler" {
  name = "invoke-worker"
  role = aws_iam_role.worker_scheduler.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "InvokeWorker"
      Effect   = "Allow"
      Action   = "lambda:InvokeFunction"
      Resource = aws_lambda_function.worker.arn
    }]
  })
}

resource "aws_scheduler_schedule" "worker" {
  for_each   = local.worker_schedules
  name       = "${local.p}-worker-${each.key}"
  group_name = "default"

  schedule_expression          = each.value.expression
  schedule_expression_timezone = "UTC"
  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = aws_lambda_function.worker.arn
    role_arn = aws_iam_role.worker_scheduler.arn
    input    = jsonencode({ units = each.value.units })
    retry_policy { # retries of the Invoke call itself (not of a failed pass); a stale tick is worthless
      maximum_event_age_in_seconds = 300
      maximum_retry_attempts       = 2
    }
  }
}
