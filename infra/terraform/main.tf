locals {
  p = var.name
}

############ Per-tenant KMS keys and Secrets Manager entries (names only; values are set out-of-band) ############
resource "aws_kms_key" "tenant" {
  for_each                = var.tenants
  description             = "${local.p} tenant ${each.key}"
  enable_key_rotation     = true
  deletion_window_in_days = 30
}

resource "aws_kms_alias" "tenant" {
  for_each      = var.tenants
  name          = "alias/${local.p}-tenant-${each.key}"
  target_key_id = aws_kms_key.tenant[each.key].id
}

locals {
  tenant_secret_purposes = ["github_app_private_key", "github_webhook", "github_token"]
  tenant_secrets = {
    for pair in setproduct(keys(var.tenants), local.tenant_secret_purposes) :
    "${pair[0]}/${pair[1]}" => { tenant = pair[0], purpose = pair[1] }
  }
}

resource "aws_secretsmanager_secret" "tenant" {
  for_each                = local.tenant_secrets
  name                    = "remediation/tenants/${each.value.tenant}/${each.value.purpose}"
  kms_key_id              = aws_kms_key.tenant[each.value.tenant].arn
  recovery_window_in_days = 14
}

############ Audit: S3 Object Lock bucket + CloudTrail ############
resource "aws_kms_key" "audit" {
  description         = "${local.p} audit"
  enable_key_rotation = true
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Sid = "root", Effect = "Allow", Principal = { AWS = "arn:${data.aws_partition.p.partition}:iam::${data.aws_caller_identity.me.account_id}:root" }, Action = "kms:*", Resource = "*" },
      { Sid = "cloudtrail", Effect = "Allow", Principal = { Service = "cloudtrail.amazonaws.com" }, Action = ["kms:GenerateDataKey*", "kms:DescribeKey"], Resource = "*" }
    ]
  })
}

resource "aws_s3_bucket" "audit" {
  bucket              = "${local.p}-audit-${data.aws_caller_identity.me.account_id}"
  object_lock_enabled = true
}

resource "aws_s3_bucket_versioning" "audit" {
  bucket = aws_s3_bucket.audit.id
  versioning_configuration { status = "Enabled" }
}

resource "aws_s3_bucket_object_lock_configuration" "audit" {
  bucket = aws_s3_bucket.audit.id
  rule {
    default_retention {
      mode = "COMPLIANCE"
      days = var.audit_retention_days
    }
  }
  depends_on = [aws_s3_bucket_versioning.audit]
}

resource "aws_s3_bucket_server_side_encryption_configuration" "audit" {
  bucket = aws_s3_bucket.audit.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.audit.arn
    }
  }
}

resource "aws_s3_bucket_public_access_block" "audit" {
  bucket                  = aws_s3_bucket.audit.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_policy" "audit" {
  bucket = aws_s3_bucket.audit.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Sid = "AclCheck", Effect = "Allow", Principal = { Service = "cloudtrail.amazonaws.com" }, Action = "s3:GetBucketAcl", Resource = aws_s3_bucket.audit.arn },
      { Sid = "Write", Effect = "Allow", Principal = { Service = "cloudtrail.amazonaws.com" }, Action = "s3:PutObject",
      Resource = "${aws_s3_bucket.audit.arn}/AWSLogs/${data.aws_caller_identity.me.account_id}/*", Condition = { StringEquals = { "s3:x-amz-acl" = "bucket-owner-full-control" } } },
      { Sid = "DenyInsecure", Effect = "Deny", Principal = "*", Action = "s3:*", Resource = [aws_s3_bucket.audit.arn, "${aws_s3_bucket.audit.arn}/*"], Condition = { Bool = { "aws:SecureTransport" = "false" } } }
    ]
  })
}

resource "aws_cloudwatch_log_group" "trail" {
  name              = "/${local.p}/cloudtrail"
  retention_in_days = 90
}

resource "aws_iam_role" "trail_logs" {
  name               = "${local.p}-trail-logs"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Principal = { Service = "cloudtrail.amazonaws.com" }, Action = "sts:AssumeRole" }] })
  inline_policy {
    name   = "logs"
    policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = "${aws_cloudwatch_log_group.trail.arn}:*" }] })
  }
}

resource "aws_cloudtrail" "this" {
  name                       = "${local.p}-trail"
  s3_bucket_name             = aws_s3_bucket.audit.id
  is_multi_region_trail      = true
  enable_log_file_validation = true
  kms_key_id                 = aws_kms_key.audit.arn
  cloud_watch_logs_group_arn = "${aws_cloudwatch_log_group.trail.arn}:*"
  cloud_watch_logs_role_arn  = aws_iam_role.trail_logs.arn
  depends_on                 = [aws_s3_bucket_policy.audit]
}

############ Queue (+DLQ), API Gateway -> SQS ############
resource "aws_sqs_queue" "dlq" {
  name                      = "${local.p}-jobs-dlq"
  message_retention_seconds = 1209600
  sqs_managed_sse_enabled   = true
}

resource "aws_sqs_queue" "jobs" {
  name                       = "${local.p}-jobs"
  visibility_timeout_seconds = 120
  sqs_managed_sse_enabled    = true
  redrive_policy             = jsonencode({ deadLetterTargetArn = aws_sqs_queue.dlq.arn, maxReceiveCount = 3 })
}

resource "aws_apigatewayv2_api" "http" {
  name          = "${local.p}-api"
  protocol_type = "HTTP"
}

resource "aws_apigatewayv2_authorizer" "jwt" {
  api_id           = aws_apigatewayv2_api.http.id
  name             = "oidc"
  authorizer_type  = "JWT"
  identity_sources = ["$request.header.Authorization"]
  jwt_configuration {
    issuer   = var.oidc_issuer
    audience = [var.oidc_audience]
  }
}

resource "aws_iam_role" "apigw_sqs" {
  name               = "${local.p}-apigw-sqs"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Principal = { Service = "apigateway.amazonaws.com" }, Action = "sts:AssumeRole" }] })
  inline_policy {
    name   = "send"
    policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "sqs:SendMessage", Resource = aws_sqs_queue.jobs.arn }] })
  }
}

resource "aws_apigatewayv2_integration" "sqs" {
  api_id              = aws_apigatewayv2_api.http.id
  integration_type    = "AWS_PROXY"
  integration_subtype = "SQS-SendMessage"
  credentials_arn     = aws_iam_role.apigw_sqs.arn
  request_parameters = {
    QueueUrl    = aws_sqs_queue.jobs.url
    MessageBody = "$request.body"
  }
}

resource "aws_apigatewayv2_route" "submit" {
  api_id             = aws_apigatewayv2_api.http.id
  route_key          = "POST /jobs"
  target             = "integrations/${aws_apigatewayv2_integration.sqs.id}"
  authorization_type = "JWT"
  authorizer_id      = aws_apigatewayv2_authorizer.jwt.id
}

resource "aws_cloudwatch_log_group" "apigw" {
  name              = "/${local.p}/apigw"
  retention_in_days = 30
}

resource "aws_apigatewayv2_stage" "default" {
  api_id      = aws_apigatewayv2_api.http.id
  name        = "$default"
  auto_deploy = true
  default_route_settings {
    throttling_burst_limit = 50
    throttling_rate_limit  = 20
  }
  access_log_settings {
    destination_arn = aws_cloudwatch_log_group.apigw.arn
    format          = jsonencode({ requestId = "$context.requestId", status = "$context.status", route = "$context.routeKey", sub = "$context.authorizer.claims.sub" })
  }
}

############ Per-tenant concurrency: DynamoDB semaphore consumed by the state machine ############
resource "aws_dynamodb_table" "semaphore" {
  name         = "${local.p}-tenant-semaphore"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "tenant_id"
  attribute {
    name = "tenant_id"
    type = "S"
  }
  point_in_time_recovery { enabled = true }
  server_side_encryption { enabled = true }
}

resource "aws_dynamodb_table_item" "cap" {
  for_each   = var.tenants
  table_name = aws_dynamodb_table.semaphore.name
  hash_key   = "tenant_id"
  item       = jsonencode({ tenant_id = { S = each.key }, running = { N = "0" }, cap = { N = tostring(each.value.max_concurrency) } })
  lifecycle { ignore_changes = [item] } # running counter is mutated at runtime
}

############ Fargate workers ############
resource "aws_ecs_cluster" "this" {
  name = "${local.p}-workers"
  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}

resource "aws_cloudwatch_log_group" "worker" {
  name              = "/${local.p}/worker"
  retention_in_days = 30
}

resource "aws_security_group" "sandbox" {
  name        = "${local.p}-sandbox"
  description = "Job sandbox: egress only to the registry mirror"
  vpc_id      = var.vpc_id
  egress {
    description = "registry mirror only"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [var.registry_mirror_cidr]
  }
}

data "aws_iam_policy_document" "ecs_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "exec" {
  name                = "${local.p}-task-exec"
  assume_role_policy  = data.aws_iam_policy_document.ecs_assume.json
  managed_policy_arns = ["arn:${data.aws_partition.p.partition}:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"]
}

# The sandbox task role is intentionally EMPTY: repo code runs here and must hold no cloud credentials.
resource "aws_iam_role" "sandbox_task" {
  name               = "${local.p}-sandbox-task-empty"
  assume_role_policy = data.aws_iam_policy_document.ecs_assume.json
}

resource "aws_ecs_task_definition" "sandbox" {
  family                   = "${local.p}-sandbox"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 1024
  memory                   = 2048
  execution_role_arn       = aws_iam_role.exec.arn
  task_role_arn            = aws_iam_role.sandbox_task.arn
  runtime_platform {
    cpu_architecture        = "X86_64"
    operating_system_family = "LINUX"
  }
  container_definitions = jsonencode([{
    name                   = "sandbox"
    image                  = var.image_uri
    essential              = true
    readonlyRootFilesystem = true
    user                   = "10001"
    linuxParameters        = { capabilities = { drop = ["ALL"] } }
    logConfiguration       = { logDriver = "awslogs", options = { awslogs-group = aws_cloudwatch_log_group.worker.name, awslogs-region = var.region, awslogs-stream-prefix = "sandbox" } }
  }])
}

# Orchestrator role: holds git/LLM/DB access. Never shares a task with repo code.
resource "aws_iam_role" "orchestrator" {
  name               = "${local.p}-orchestrator"
  assume_role_policy = data.aws_iam_policy_document.ecs_assume.json
}

resource "aws_iam_role_policy" "orchestrator" {
  name = "access"
  role = aws_iam_role.orchestrator.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["secretsmanager:GetSecretValue"], Resource = "arn:${data.aws_partition.p.partition}:secretsmanager:${var.region}:${data.aws_caller_identity.me.account_id}:secret:remediation/*" },
      { Effect = "Allow", Action = ["kms:Decrypt"], Resource = [for k in aws_kms_key.tenant : k.arn] },
      { Effect = "Allow", Action = ["bedrock:InvokeModel", "bedrock:Converse"], Resource = var.bedrock_model_arns }
    ]
  })
}

############ Step Functions: one execution per job, semaphore per tenant ############
resource "aws_iam_role" "sfn" {
  name               = "${local.p}-sfn"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Principal = { Service = "states.amazonaws.com" }, Action = "sts:AssumeRole" }] })
  inline_policy {
    name = "run"
    policy = jsonencode({
      Version = "2012-10-17"
      Statement = [
        { Effect = "Allow", Action = ["dynamodb:UpdateItem"], Resource = aws_dynamodb_table.semaphore.arn },
        { Effect = "Allow", Action = ["ecs:RunTask", "ecs:StopTask", "ecs:DescribeTasks"], Resource = "*" },
        { Effect = "Allow", Action = ["iam:PassRole"], Resource = [aws_iam_role.exec.arn, aws_iam_role.sandbox_task.arn] },
        { Effect = "Allow", Action = ["events:PutTargets", "events:PutRule", "events:DescribeRule"], Resource = "*" },
        { Effect = "Allow", Action = ["logs:CreateLogDelivery", "logs:PutLogEvents", "logs:UpdateLogDelivery", "logs:DescribeLogGroups", "logs:CreateLogGroup", "logs:PutResourcePolicy", "logs:DescribeResourcePolicies", "logs:GetLogDelivery", "logs:ListLogDeliveries", "logs:DeleteLogDelivery"], Resource = "*" }
      ]
    })
  }
}

resource "aws_cloudwatch_log_group" "sfn" {
  name              = "/${local.p}/sfn"
  retention_in_days = 30
}

resource "aws_sfn_state_machine" "job" {
  name     = "${local.p}-job"
  role_arn = aws_iam_role.sfn.arn
  logging_configuration {
    log_destination        = "${aws_cloudwatch_log_group.sfn.arn}:*"
    include_execution_data = false
    level                  = "ERROR"
  }
  definition = jsonencode({
    Comment = "One execution per remediation job. Input: {tenant_id, job_id}"
    StartAt = "Acquire"
    States = {
      Acquire = {
        Type     = "Task"
        Resource = "arn:${data.aws_partition.p.partition}:states:::dynamodb:updateItem"
        Parameters = {
          TableName                 = aws_dynamodb_table.semaphore.name
          Key                       = { tenant_id = { "S.$" = "$.tenant_id" } }
          UpdateExpression          = "SET running = running + :one"
          ConditionExpression       = "running < cap"
          ExpressionAttributeValues = { ":one" = { N = "1" } }
        }
        ResultPath = null
        Retry      = [{ ErrorEquals = ["DynamoDB.ConditionalCheckFailedException"], IntervalSeconds = 15, BackoffRate = 1.5, MaxAttempts = 40 }]
        Catch      = [{ ErrorEquals = ["States.ALL"], Next = "FailNoSlot", ResultPath = "$.error" }]
        Next       = "RunSandbox"
      }
      RunSandbox = {
        Type     = "Task"
        Resource = "arn:${data.aws_partition.p.partition}:states:::ecs:runTask.sync"
        Parameters = {
          LaunchType           = "FARGATE"
          Cluster              = aws_ecs_cluster.this.arn
          TaskDefinition       = aws_ecs_task_definition.sandbox.arn
          NetworkConfiguration = { AwsvpcConfiguration = { Subnets = var.private_subnet_ids, SecurityGroups = [aws_security_group.sandbox.id], AssignPublicIp = "DISABLED" } }
          Overrides            = { ContainerOverrides = [{ Name = "sandbox", Environment = [{ Name = "JOB_ID", "Value.$" = "$.job_id" }, { Name = "TENANT_ID", "Value.$" = "$.tenant_id" }] }] }
        }
        ResultPath = "$.task"
        Retry      = [{ ErrorEquals = ["States.TaskFailed"], IntervalSeconds = 30, MaxAttempts = 2, BackoffRate = 2 }]
        Catch      = [{ ErrorEquals = ["States.ALL"], Next = "ReleaseThenFail", ResultPath = "$.error" }]
        Next       = "Release"
      }
      Release = {
        Type     = "Task"
        Resource = "arn:${data.aws_partition.p.partition}:states:::dynamodb:updateItem"
        Parameters = {
          TableName                 = aws_dynamodb_table.semaphore.name
          Key                       = { tenant_id = { "S.$" = "$.tenant_id" } }
          UpdateExpression          = "SET running = running - :one"
          ExpressionAttributeValues = { ":one" = { N = "1" } }
        }
        ResultPath = null
        End        = true
      }
      ReleaseThenFail = {
        Type     = "Task"
        Resource = "arn:${data.aws_partition.p.partition}:states:::dynamodb:updateItem"
        Parameters = {
          TableName                 = aws_dynamodb_table.semaphore.name
          Key                       = { tenant_id = { "S.$" = "$.tenant_id" } }
          UpdateExpression          = "SET running = running - :one"
          ExpressionAttributeValues = { ":one" = { N = "1" } }
        }
        ResultPath = null
        Next       = "FailJob"
      }
      FailJob    = { Type = "Fail", Error = "JobFailed", Cause = "sandbox task failed after retries" }
      FailNoSlot = { Type = "Fail", Error = "NoConcurrencySlot", Cause = "tenant concurrency cap not released in time" }
    }
  })
}

# SQS -> Step Functions (one execution per message) via EventBridge Pipes
resource "aws_iam_role" "pipe" {
  name               = "${local.p}-pipe"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Principal = { Service = "pipes.amazonaws.com" }, Action = "sts:AssumeRole" }] })
  inline_policy {
    name = "p"
    policy = jsonencode({
      Version = "2012-10-17"
      Statement = [
        { Effect = "Allow", Action = ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"], Resource = aws_sqs_queue.jobs.arn },
        { Effect = "Allow", Action = ["states:StartExecution"], Resource = aws_sfn_state_machine.job.arn }
      ]
    })
  }
}

resource "aws_pipes_pipe" "jobs" {
  name     = "${local.p}-jobs"
  role_arn = aws_iam_role.pipe.arn
  source   = aws_sqs_queue.jobs.arn
  target   = aws_sfn_state_machine.job.arn
  source_parameters {
    sqs_queue_parameters { batch_size = 1 }
  }
  target_parameters {
    step_function_state_machine_parameters { invocation_type = "FIRE_AND_FORGET" }
    input_template = "{\"tenant_id\": <$.body.tenant_id>, \"job_id\": <$.body.job_id>}"
  }
}

############ Postgres (pooled tenancy; row-level security enforces isolation) ############
resource "aws_db_subnet_group" "this" {
  name       = "${local.p}-db"
  subnet_ids = var.private_subnet_ids
}

resource "aws_security_group" "db" {
  name   = "${local.p}-db"
  vpc_id = var.vpc_id
}

resource "aws_db_instance" "pg" {
  identifier                   = "${local.p}-pg"
  engine                       = "postgres"
  engine_version               = "17"
  instance_class               = var.db_instance_class
  allocated_storage            = 50
  storage_encrypted            = true
  manage_master_user_password  = true # password lives in Secrets Manager, never in state/code
  username                     = "rem_admin"
  db_subnet_group_name         = aws_db_subnet_group.this.name
  vpc_security_group_ids       = [aws_security_group.db.id]
  backup_retention_period      = 14
  deletion_protection          = true
  multi_az                     = true
  publicly_accessible          = false
  skip_final_snapshot          = false
  final_snapshot_identifier    = "${local.p}-pg-final"
  performance_insights_enabled = true
}

############ Monitoring ############
resource "aws_sns_topic" "alarms" { name = "${local.p}-alarms" }

resource "aws_sns_topic_subscription" "email" {
  count     = var.alarm_email == "" ? 0 : 1
  topic_arn = aws_sns_topic.alarms.arn
  protocol  = "email"
  endpoint  = var.alarm_email
}

resource "aws_cloudwatch_metric_alarm" "dlq" {
  alarm_name          = "${local.p}-dlq-not-empty"
  namespace           = "AWS/SQS"
  metric_name         = "ApproximateNumberOfMessagesVisible"
  dimensions          = { QueueName = aws_sqs_queue.dlq.name }
  statistic           = "Maximum"
  period              = 60
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  alarm_actions       = [aws_sns_topic.alarms.arn]
}

resource "aws_cloudwatch_metric_alarm" "queue_age" {
  alarm_name          = "${local.p}-queue-age"
  namespace           = "AWS/SQS"
  metric_name         = "ApproximateAgeOfOldestMessage"
  dimensions          = { QueueName = aws_sqs_queue.jobs.name }
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 2
  threshold           = 1800
  comparison_operator = "GreaterThanThreshold"
  alarm_actions       = [aws_sns_topic.alarms.arn]
}

resource "aws_cloudwatch_metric_alarm" "sfn_failed" {
  alarm_name          = "${local.p}-sfn-failed"
  namespace           = "AWS/States"
  metric_name         = "ExecutionsFailed"
  dimensions          = { StateMachineArn = aws_sfn_state_machine.job.arn }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  alarm_actions       = [aws_sns_topic.alarms.arn]
}

resource "aws_cloudwatch_metric_alarm" "api_5xx" {
  alarm_name          = "${local.p}-api-5xx"
  namespace           = "AWS/ApiGateway"
  metric_name         = "5xx"
  dimensions          = { ApiId = aws_apigatewayv2_api.http.id }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 5
  comparison_operator = "GreaterThanThreshold"
  alarm_actions       = [aws_sns_topic.alarms.arn]
}

output "api_endpoint" { value = aws_apigatewayv2_api.http.api_endpoint }
output "audit_bucket" { value = aws_s3_bucket.audit.id }
output "state_machine_arn" { value = aws_sfn_state_machine.job.arn }
