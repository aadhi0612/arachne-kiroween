output "site_url" {
  description = "The one public origin (CloudFront): UI, API and MCP."
  value       = local.public_url
}

output "mcp_url" {
  description = "MCP endpoint (POST, Bearer token): also its OAuth resource identifier."
  value       = "${local.public_url}/mcp"
}

output "cloudfront_domain" {
  value = aws_cloudfront_distribution.site.domain_name
}

output "ecr_repository_url" {
  value = aws_ecr_repository.app.repository_url
}

output "api_function_name" {
  value = aws_lambda_function.api.function_name
}

output "dynamodb_tables" {
  value = { for k, t in aws_dynamodb_table.app : k => t.name }
}

output "ui_url" {
  description = "Amplify default host for the static UI (serves once the repo is connected and a build has run)."
  value       = "https://${aws_amplify_branch.ui.branch_name}.${aws_amplify_app.ui.default_domain}"
}

output "amplify_app_id" {
  value = aws_amplify_app.ui.id
}

output "acm_certificate_arn" {
  description = "Validated cert for domain_name: the CloudFront distribution's viewer certificate."
  value       = aws_acm_certificate_validation.site.certificate_arn
}

output "cognito_hosted_ui" {
  value = local.cognito_base_url
}

output "cognito_user_pool_id" {
  value = aws_cognito_user_pool.this.id
}

output "web_client_id" {
  value = aws_cognito_user_pool_client.web.id
}

# OIDC endpoints (also wired into the API Lambda's env).
output "oidc_issuer" {
  value = local.oidc_issuer
}

output "oidc_endpoints" {
  value = {
    jwks_uri      = local.oidc_jwks_uri
    authorize_url = local.oidc_authorize_url
    token_url     = local.oidc_token_url
    userinfo_url  = local.oidc_userinfo_url
  }
}

output "route53_name_servers" {
  description = "The registrar for the parent domain must delegate domain_name to exactly these (NS records)."
  value       = data.aws_route53_zone.site.name_servers
}

output "app_secret_names" {
  value = local.secret_name
}

output "mcp_client_id" {
  value = aws_cognito_user_pool_client.mcp.id
}

output "mcp_resource_scope" {
  value = local.mcp_resource_scope
}

output "fix_job_project" {
  description = "CodeBuild project the dispatcher starts (FIX_JOB_PROJECT for remediation.lambda_worker)."
  value       = aws_codebuild_project.fix_job.name
}

output "fix_job_runner_repository_url" {
  value = aws_ecr_repository.job_runner.repository_url
}

output "toolchains_repository_url" {
  value = aws_ecr_repository.toolchains.repository_url
}

output "dispatcher_role_arn" {
  description = "Role of the worker Lambda (worker.tf): queue/sweeps + StartBuild on the fix-job project only."
  value       = aws_iam_role.dispatcher.arn
}

output "worker_function_name" {
  description = "The scheduled worker Lambda (reap, dispatch, sweeps). Smoke-test: invoke with {\"units\": [\"reap_jobs\"]}."
  value       = aws_lambda_function.worker.function_name
}
