output "site_url" {
  description = "UI (/ and /app), API (/api, /auth) and MCP (/mcp) on one host."
  value       = local.public_url
}

output "cognito_hosted_ui" {
  value = local.cognito_base_url
}

output "cognito_user_pool_id" {
  value = aws_cognito_user_pool.this.id
}

output "oidc_issuer" {
  value = local.oidc_issuer
}

output "route53_name_servers" {
  description = "The registrar for the parent domain must delegate domain_name to exactly these (NS records)."
  value       = data.aws_route53_zone.site.name_servers
}

output "ecr_repository_url" {
  value = aws_ecr_repository.app.repository_url
}

output "db_cluster_arn" {
  value = aws_rds_cluster.pg.arn
}

output "db_master_secret_arn" {
  description = "RDS-managed master secret; use with the RDS Data API to create rem_owner/rem_app (see report)."
  value       = aws_rds_cluster.pg.master_user_secret[0].secret_arn
}

output "app_secret_names" {
  value = local.secret_name
}

output "migrate_command" {
  value = "aws ecs run-task --cluster ${aws_ecs_cluster.this.name} --launch-type FARGATE --task-definition ${aws_ecs_task_definition.app["migrate"].family} --network-configuration 'awsvpcConfiguration={subnets=[${join(",", aws_subnet.public[*].id)}],securityGroups=[${aws_security_group.app.id}],assignPublicIp=ENABLED}'"
}

output "mcp_client_id" {
  value = aws_cognito_user_pool_client.mcp.id
}

output "mcp_resource_scope" {
  value = local.mcp_resource_scope
}
