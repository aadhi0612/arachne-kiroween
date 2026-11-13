############ ECR (image not built/pushed yet) ############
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

############ Logs ############
resource "aws_cloudwatch_log_group" "svc" {
  for_each          = toset(["api", "worker", "mcp", "migrate"])
  name              = "/${local.p}/${each.key}"
  retention_in_days = 14
}

############ IAM: least privilege, no wildcards except ecr:GetAuthorizationToken (AWS requires Resource "*") ############
data "aws_iam_policy_document" "ecs_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
  }
}

# Execution role: pull from this one repo, write to these log groups. Secrets are NOT injected by ECS.
resource "aws_iam_role" "exec" {
  name               = "${local.p}-task-exec"
  assume_role_policy = data.aws_iam_policy_document.ecs_assume.json
}

data "aws_iam_policy_document" "exec" {
  statement {
    sid       = "EcrAuth"
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"] # API does not support resource-level permissions
  }
  statement {
    sid       = "EcrPull"
    actions   = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"]
    resources = [aws_ecr_repository.app.arn]
  }
  statement {
    sid       = "Logs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = [for g in aws_cloudwatch_log_group.svc : "${g.arn}:log-stream:*"]
  }
}

resource "aws_iam_role_policy" "exec" {
  name   = "pull-and-log"
  role   = aws_iam_role.exec.id
  policy = data.aws_iam_policy_document.exec.json
}

# Task roles: each reads only the named secrets its process calls GetSecretValue on.
locals {
  task_secrets = {
    api     = ["database_url", "account_identity_salt", "session_state_key", "oidc_client_secret"]
    worker  = ["database_url", "account_identity_salt"]
    mcp     = ["database_url", "account_identity_salt"]
    migrate = ["database_owner_url"] # owner (BYPASSRLS) URL never reaches api/worker
  }
}

resource "aws_iam_role" "task" {
  for_each           = local.task_secrets
  name               = "${local.p}-${each.key}-task"
  assume_role_policy = data.aws_iam_policy_document.ecs_assume.json
}

resource "aws_iam_role_policy" "task" {
  for_each = local.task_secrets
  name     = "read-secrets"
  role     = aws_iam_role.task[each.key].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["secretsmanager:GetSecretValue"]
      Resource = [for s in each.value : aws_secretsmanager_secret.app[s].arn]
    }]
  })
}

############ Cluster ############
resource "aws_ecs_cluster" "this" {
  name = local.p
}

resource "aws_ecs_cluster_capacity_providers" "this" {
  cluster_name       = aws_ecs_cluster.this.name
  capacity_providers = ["FARGATE", "FARGATE_SPOT"]
}

############ Task definitions ############
locals {
  image = "${aws_ecr_repository.app.repository_url}:${var.image_tag}"

  base_env = merge(
    {
      PROFILE                  = "prod" # metered; BILLING_PROVIDER left unset (placeholder is refused in prod)
      SECRET_PROVIDER          = "aws"
      AWS_REGION               = var.region
      DATABASE_URL_SECRET      = local.secret_name["database_url"]
      ACCOUNT_SALT_SECRET      = local.secret_name["account_identity_salt"]
      SESSION_STATE_KEY_SECRET = local.secret_name["session_state_key"]
      OIDC_ISSUER              = local.oidc_issuer
      OIDC_JWKS_URI            = local.oidc_jwks_uri
      OAUTH_AUDIENCE           = local.public_url
      PUBLIC_URL               = local.public_url
      LLM_PROVIDER             = var.llm_provider
      SCM                      = var.scm
      LOCAL_SCM_DIR            = "/work/scm"
      WORKSPACE_ROOT           = "/work"
    },
    var.registry_url != "" ? { REGISTRY_URL = var.registry_url } : {},
  )

  # uvicorn (proxy headers on by default) takes the client IP from X-Forwarded-For only when the peer is trusted.
  # Trust the VPC (= the ALB nodes; task ingress is ALB-only) so the per-IP limits on /auth/* and /mcp see real
  # clients, not the ALB. Never "*": uvicorn then takes the left-most, client-spoofable XFF entry.
  proxy_env = { FORWARDED_ALLOW_IPS = var.vpc_cidr }

  # Browser login against Cognito (cognito.tf). Same env surface bootstrap.build_browser_auth already reads.
  api_env = merge(local.base_env, local.proxy_env, {
    OIDC_CLIENT_ID          = aws_cognito_user_pool_client.web.id
    OIDC_AUTHORIZE_URL      = local.oidc_authorize_url
    OIDC_TOKEN_URL          = local.oidc_token_url
    OIDC_REDIRECT_URI       = "${local.public_url}/auth/callback"
    OIDC_CLIENT_SECRET_NAME = local.secret_name["oidc_client_secret"]
  })

  # MCP_PUBLIC_URL is the host root because the route is /mcp. MCP_AUDIENCE must differ from OAUTH_AUDIENCE so an
  # API token is never accepted by MCP.
  mcp_env = merge(local.base_env, local.proxy_env, {
    MCP_PUBLIC_URL     = local.public_url
    MCP_AUDIENCE       = aws_cognito_resource_server.mcp.identifier # "${local.public_url}/mcp"
    MCP_RESOURCE_SCOPE = local.mcp_resource_scope                   # Cognito access tokens: no aud, this scope
    OIDC_USERINFO_URL  = local.oidc_userinfo_url                    # email for tokens that have only sub
  })

  tasks = {
    api     = { cpu = 512, memory = 1024, env = local.api_env, command = null, port = true }
    mcp     = { cpu = 512, memory = 1024, env = local.mcp_env, command = ["uvicorn", "remediation.bootstrap:mcp_app", "--factory", "--host", "0.0.0.0", "--port", "8000"], port = true }
    worker  = { cpu = 1024, memory = 2048, env = merge(local.base_env, { WORKER_MAX_POLL_SECONDS = tostring(var.worker_max_poll_seconds) }), command = ["python", "-m", "remediation.bootstrap"], port = false }
    migrate = { cpu = 256, memory = 512, env = merge(local.base_env, { OWNER_URL_SECRET = local.secret_name["database_owner_url"] }), command = ["python", "-m", "remediation.migrate_cli"], port = false }
  }
}

resource "aws_ecs_task_definition" "app" {
  for_each                 = local.tasks
  family                   = "${local.p}-${each.key}"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = each.value.cpu
  memory                   = each.value.memory
  execution_role_arn       = aws_iam_role.exec.arn
  task_role_arn            = aws_iam_role.task[each.key].arn
  runtime_platform {
    cpu_architecture        = var.cpu_architecture
    operating_system_family = "LINUX"
  }
  container_definitions = jsonencode([merge(
    {
      name            = each.key
      image           = local.image
      essential       = true
      user            = "10001"
      environment     = [for k, v in each.value.env : { name = k, value = v }]
      linuxParameters = { capabilities = { drop = ["ALL"] } }
      logConfiguration = {
        logDriver = "awslogs"
        options = {
          awslogs-group         = aws_cloudwatch_log_group.svc[each.key].name
          awslogs-region        = var.region
          awslogs-stream-prefix = each.key
        }
      }
    },
    each.value.command == null ? {} : { command = each.value.command },
    # No ECS container healthCheck: ECS ignores the image HEALTHCHECK; the API is health-checked by the ALB.
    each.value.port ? { portMappings = [{ containerPort = 8000, protocol = "tcp" }] } : {},
  )])
}

############ Services (migrate is a one-off: aws ecs run-task, see outputs) ############
locals {
  task_network = {
    subnets          = aws_subnet.public[*].id
    security_groups  = [aws_security_group.app.id]
    assign_public_ip = true # no NAT in the MVP; ingress is still ALB-only via the SG
  }
}

resource "aws_ecs_service" "api" {
  name                              = "${local.p}-api"
  cluster                           = aws_ecs_cluster.this.id
  task_definition                   = aws_ecs_task_definition.app["api"].arn
  desired_count                     = var.api_desired_count
  launch_type                       = "FARGATE"
  health_check_grace_period_seconds = 60
  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }
  network_configuration {
    subnets          = local.task_network.subnets
    security_groups  = local.task_network.security_groups
    assign_public_ip = local.task_network.assign_public_ip
  }
  load_balancer {
    target_group_arn = aws_lb_target_group.api.arn
    container_name   = "api"
    container_port   = 8000
  }
  depends_on = [aws_lb_listener.https]
}

resource "aws_ecs_service" "mcp" {
  name                              = "${local.p}-mcp"
  cluster                           = aws_ecs_cluster.this.id
  task_definition                   = aws_ecs_task_definition.app["mcp"].arn
  desired_count                     = var.mcp_desired_count
  health_check_grace_period_seconds = 60
  # Spot: stateless request/response; an interruption drops in-flight calls, which MCP clients retry.
  capacity_provider_strategy {
    capacity_provider = "FARGATE_SPOT"
    weight            = 1
  }
  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }
  network_configuration {
    subnets          = local.task_network.subnets
    security_groups  = local.task_network.security_groups
    assign_public_ip = local.task_network.assign_public_ip
  }
  load_balancer {
    target_group_arn = aws_lb_target_group.mcp.arn
    container_name   = "mcp"
    container_port   = 8000
  }
  depends_on = [aws_lb_listener_rule.mcp, aws_ecs_cluster_capacity_providers.this]
}

resource "aws_ecs_service" "worker" {
  name            = "${local.p}-worker"
  cluster         = aws_ecs_cluster.this.id
  task_definition = aws_ecs_task_definition.app["worker"].arn
  desired_count   = var.worker_desired_count
  # Spot: jobs are leased and re-picked after lease expiry, so interruption is tolerable (~70% cheaper).
  capacity_provider_strategy {
    capacity_provider = "FARGATE_SPOT"
    weight            = 1
  }
  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }
  network_configuration {
    subnets          = local.task_network.subnets
    security_groups  = local.task_network.security_groups
    assign_public_ip = local.task_network.assign_public_ip
  }
  depends_on = [aws_ecs_cluster_capacity_providers.this]
}
