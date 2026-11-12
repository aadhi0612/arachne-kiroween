output "api_url" {
  value = local.public_url
}

output "ui_url" {
  value = "https://${aws_cloudfront_distribution.ui.domain_name}"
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

output "ui_sync_command" {
  value = "aws s3 sync ${var.ui_source_dir} s3://${aws_s3_bucket.ui.id}/ --delete && aws cloudfront create-invalidation --distribution-id ${aws_cloudfront_distribution.ui.id} --paths '/*'"
}

output "migrate_command" {
  value = "aws ecs run-task --cluster ${aws_ecs_cluster.this.name} --launch-type FARGATE --task-definition ${aws_ecs_task_definition.app["migrate"].family} --network-configuration 'awsvpcConfiguration={subnets=[${join(",", aws_subnet.public[*].id)}],securityGroups=[${aws_security_group.app.id}],assignPublicIp=ENABLED}'"
}
