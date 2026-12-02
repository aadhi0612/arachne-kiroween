# The app reads secrets itself at runtime by NAME (SECRET_PROVIDER=aws -> GetSecretValue), expecting plain strings.
# Values are generated here (never hardcoded). NOTE: they are stored in Terraform state -> state must be encrypted.
# DB credentials/URLs were removed with Aurora; the serverless (DynamoDB) backend will need its own IAM, not secrets.
# Consumer: the API Lambda (lambda.tf), granted GetSecretValue on exactly these ARNs.
resource "random_password" "account_salt" {
  length = 48
}

resource "random_password" "session_state_key" {
  length = 48
}

resource "random_password" "billing_webhook" {
  length = 40
}

# CloudFront -> API Gateway origin header (cloudfront.tf); the Lambda refuses requests without it. Alphanumeric only:
# it travels as an HTTP header value.
resource "random_password" "origin_verify" {
  length  = 48
  special = false
}

locals {
  secret_values = {
    account_identity_salt = random_password.account_salt.result
    session_state_key     = random_password.session_state_key.result
    # Cognito app-client secret, read by bootstrap.build_browser_auth via OIDC_CLIENT_SECRET_NAME.
    oidc_client_secret = aws_cognito_user_pool_client.web.client_secret
    # Placeholder: replace out-of-band with `aws secretsmanager put-secret-value` (Terraform ignores later changes).
    billing_webhook_secret = random_password.billing_webhook.result
    origin_verify          = random_password.origin_verify.result
    # "Continue with GitHub" (api/github_routes.py): the GitHub OAuth App's client id and secret. Secrets Manager refuses an
    # empty value, so the placeholder is the literal "not-configured", which the app reads as "feature off". Set the real
    # values out-of-band (aws secretsmanager put-secret-value); ignore_changes below keeps Terraform from resetting them.
    github_oauth_client_id     = "not-configured"
    github_oauth_client_secret = "not-configured"
    # "Continue with GitLab" (api/gitlab_routes.py, gitlab.com only): the GitLab OAuth application's id and secret, same
    # placeholder mechanism as the GitHub pair above.
    gitlab_oauth_client_id     = "not-configured"
    gitlab_oauth_client_secret = "not-configured"
    # "Continue with Bitbucket" (api/bitbucket_routes.py, Bitbucket Cloud only): the Bitbucket OAuth consumer's key and
    # secret, same placeholder mechanism as above.
    bitbucket_oauth_client_id     = "not-configured"
    bitbucket_oauth_client_secret = "not-configured"
  }
  placeholder_secrets = toset(["billing_webhook_secret", "github_oauth_client_id", "github_oauth_client_secret", "gitlab_oauth_client_id", "gitlab_oauth_client_secret", "bitbucket_oauth_client_id", "bitbucket_oauth_client_secret"])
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
