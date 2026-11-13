# The app reads secrets itself at runtime by NAME (SECRET_PROVIDER=aws -> GetSecretValue), expecting plain strings.
# Values are generated here (never hardcoded). NOTE: they are stored in Terraform state -> state must be encrypted.
resource "random_password" "db_app" {
  length  = 32
  special = false # embedded in a URL
}

resource "random_password" "db_owner" {
  length  = 32
  special = false
}

resource "random_password" "account_salt" {
  length = 48
}

resource "random_password" "session_state_key" {
  length = 48
}

resource "random_password" "billing_webhook" {
  length = 40
}

locals {
  db_host = aws_rds_cluster.pg.endpoint
  db_name = aws_rds_cluster.pg.database_name
  secret_values = {
    database_url          = "postgresql+psycopg://rem_app:${random_password.db_app.result}@${local.db_host}:5432/${local.db_name}"
    database_owner_url    = "postgresql+psycopg://rem_owner:${random_password.db_owner.result}@${local.db_host}:5432/${local.db_name}"
    account_identity_salt = random_password.account_salt.result
    session_state_key     = random_password.session_state_key.result
    # Cognito app-client secret, read by bootstrap.build_browser_auth via OIDC_CLIENT_SECRET_NAME.
    oidc_client_secret = aws_cognito_user_pool_client.web.client_secret
    # Placeholder: replace out-of-band with `aws secretsmanager put-secret-value` (Terraform ignores later changes).
    billing_webhook_secret = random_password.billing_webhook.result
  }
  placeholder_secrets = toset(["billing_webhook_secret"])
  secret_name         = { for k in keys(local.secret_values) : k => "${local.p}/${k}" }
}

resource "aws_secretsmanager_secret" "app" {
  for_each                = local.secret_values
  name                    = local.secret_name[each.key]
  recovery_window_in_days = 7
}

resource "aws_secretsmanager_secret_version" "managed" {
  for_each      = { for k, v in local.secret_values : k => v if !contains(local.placeholder_secrets, k) }
  secret_id     = aws_secretsmanager_secret.app[each.key].id
  secret_string = each.value
}

resource "aws_secretsmanager_secret_version" "placeholder" {
  for_each      = local.placeholder_secrets
  secret_id     = aws_secretsmanager_secret.app[each.key].id
  secret_string = local.secret_values[each.key]
  lifecycle { ignore_changes = [secret_string] }
}
