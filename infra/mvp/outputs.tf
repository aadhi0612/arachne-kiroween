output "site_url" {
  description = "PLANNED public origin. NO TARGET YET: no DNS record points at it (see dns.tf / report)."
  value       = local.public_url
}

output "ui_url" {
  description = "Amplify default host for the static UI (serves once the repo is connected and a build has run)."
  value       = "https://${aws_amplify_branch.ui.branch_name}.${aws_amplify_app.ui.default_domain}"
}

output "amplify_app_id" {
  value = aws_amplify_app.ui.id
}

output "acm_certificate_arn" {
  description = "Validated cert for domain_name. No consumer yet; reuse for an API Gateway custom domain."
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

# OIDC endpoints the future API compute needs as env (OIDC_ISSUER/JWKS/AUTHORIZE/TOKEN/USERINFO URLs).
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
