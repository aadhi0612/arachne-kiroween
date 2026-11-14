# Real browser login: Cognito user pool + managed login (v2, branded per app client, on a prefix domain), email/password only.
#
# Matches what the app validates (remediation/api/auth_routes.py OIDCClient): authorization-code + PKCE S256, scope
# "openid email profile", confidential client (token endpoint called with HTTP Basic client_id:secret), ID token with
#   iss = https://cognito-idp.<region>.amazonaws.com/<pool id>, aud = client id, nonce echoed, email,
#   email_verified (boolean; sign-in is refused unless true -> emails are verified by code before first sign-in).
# The web app uses only the ID token. MCP clients use an ACCESS token from the separate public "mcp" client below:
# it has no `aud` and no `email`, so the MCP server admits it by the resource-server scope (MCP_RESOURCE_SCOPE) and
# fetches the email from UserInfo (OIDC_USERINFO_URL). The API bearer path still does not accept Cognito tokens.
#
# All three URLs live on the ONE CloudFront hostname (cloudfront.tf; apex record in dns.tf): the web client's callback
# <public_url>/auth/callback (CloudFront /auth/* -> API Gateway -> Lambda, FastAPI route), its logout URL <public_url>/
# (default behaviour -> Amplify UI), and the MCP resource-server identifier <public_url>/mcp, which is exactly the MCP
# endpoint (CloudFront /mcp -> Lambda) and the Lambda's MCP_AUDIENCE / MCP_PUBLIC_URL.
resource "aws_cognito_user_pool" "this" {
  name                     = local.p
  user_pool_tier           = "ESSENTIALS" # managed login (v2) needs Essentials/Plus; 10k MAU/month free, then $0.015/MAU
  username_attributes      = ["email"]
  auto_verified_attributes = ["email"]
  deletion_protection      = "ACTIVE" # holds user identities; flip to INACTIVE before teardown
  mfa_configuration        = "OFF"

  username_configuration { case_sensitive = false }

  password_policy {
    minimum_length                   = 12
    require_lowercase                = true
    require_uppercase                = true
    require_numbers                  = true
    require_symbols                  = false
    temporary_password_validity_days = 3
  }

  account_recovery_setting {
    recovery_mechanism {
      name     = "verified_email"
      priority = 1
    }
  }

  # Cognito's built-in sender: ~50 emails/day account-wide. Switch to SES (email_sending_account = "DEVELOPER")
  # before real sign-up traffic.
  email_configuration { email_sending_account = "COGNITO_DEFAULT" }

  admin_create_user_config { allow_admin_create_user_only = false } # self sign-up on
}

# Hosted UI at https://<cognito_domain_prefix>.auth.<region>.amazoncognito.com (prefix must be globally unique in the
# region). A custom domain (auth.<domain_name>) is a later nicety: it needs another us-east-1 cert + alias record.
# managed_login_version 2 = managed login. Every app client that uses the domain needs its own
# aws_cognito_managed_login_branding (below) or its pages show an error, so the domain switch waits on both styles.
# Rollback to the classic hosted UI: see cognito/README.md.
resource "aws_cognito_user_pool_domain" "this" {
  domain                = var.cognito_domain_prefix
  user_pool_id          = aws_cognito_user_pool.this.id
  managed_login_version = 2

  depends_on = [aws_cognito_managed_login_branding.client]
}

resource "aws_cognito_user_pool_client" "web" {
  name            = "${local.p}-web"
  user_pool_id    = aws_cognito_user_pool.this.id
  generate_secret = true # the app is a confidential client (secret read from Secrets Manager, see secrets.tf)

  allowed_oauth_flows_user_pool_client = true
  allowed_oauth_flows                  = ["code"]
  allowed_oauth_scopes                 = ["openid", "email", "profile"]
  callback_urls                        = ["${local.public_url}/auth/callback"]
  logout_urls                          = ["${local.public_url}/"]
  # TODO(owner): Google sign-in. Once a Google OAuth client (id + secret) exists, add an
  #   aws_cognito_identity_provider { provider_name = "Google", provider_type = "Google",
  #     provider_details = { client_id, client_secret (from a Secrets Manager/tfvars input, never committed),
  #                          authorize_scopes = "openid email profile" },
  #     attribute_mapping = { email = "email", email_verified = "email_verified", name = "name", username = "sub" } }
  # and add "Google" here (plus depends_on that resource). Google's redirect URI to register:
  #   https://<cognito_domain_prefix>.auth.<region>.amazoncognito.com/oauth2/idpresponse
  # Keep email_verified mapped: the app refuses sign-in without a verified email (account-takeover guard).
  supported_identity_providers = ["COGNITO"]

  explicit_auth_flows           = ["ALLOW_USER_SRP_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
  prevent_user_existence_errors = "ENABLED"
  enable_token_revocation       = true

  id_token_validity      = 60
  access_token_validity  = 60
  refresh_token_validity = 1
  token_validity_units {
    id_token      = "minutes"
    access_token  = "minutes"
    refresh_token = "days"
  }
}

# The MCP API as an OAuth resource server. identifier = MCP_AUDIENCE, so the full scope is "<MCP_AUDIENCE>/invoke".
resource "aws_cognito_resource_server" "mcp" {
  identifier   = "${local.public_url}/mcp"
  name         = "${local.p}-mcp"
  user_pool_id = aws_cognito_user_pool.this.id

  scope {
    scope_name        = "invoke"
    scope_description = "Call the Arachne MCP server"
  }
}

# Public (no secret) authorization-code + PKCE client for native / CLI MCP clients. Separate from the confidential web
# client so the web client's config and token audience are untouched. openid + email are needed for UserInfo.
resource "aws_cognito_user_pool_client" "mcp" {
  name            = "${local.p}-mcp"
  user_pool_id    = aws_cognito_user_pool.this.id
  generate_secret = false

  allowed_oauth_flows_user_pool_client = true
  allowed_oauth_flows                  = ["code"]
  allowed_oauth_scopes                 = ["openid", "email", local.mcp_resource_scope]
  callback_urls                        = var.mcp_client_callback_urls
  supported_identity_providers         = ["COGNITO"]

  explicit_auth_flows           = ["ALLOW_REFRESH_TOKEN_AUTH"]
  prevent_user_existence_errors = "ENABLED"
  enable_token_revocation       = true

  id_token_validity      = 60
  access_token_validity  = 60
  refresh_token_validity = 7
  token_validity_units {
    id_token      = "minutes"
    access_token  = "minutes"
    refresh_token = "days"
  }
}

locals {
  mcp_resource_scope = one(aws_cognito_resource_server.mcp.scope_identifiers) # "<identifier>/invoke"
  oidc_userinfo_url  = "${local.cognito_base_url}/oauth2/userInfo"
  oidc_issuer        = "https://${aws_cognito_user_pool.this.endpoint}"
  oidc_jwks_uri      = "${local.oidc_issuer}/.well-known/jwks.json"
  cognito_base_url   = "https://${aws_cognito_user_pool_domain.this.domain}.auth.${var.region}.amazoncognito.com"
  oidc_authorize_url = "${local.cognito_base_url}/oauth2/authorize"
  oidc_token_url     = "${local.cognito_base_url}/oauth2/token"
}

# Managed login styles (one per app client, same look): the Arachne landing palette in light AND dark mode, following
# the browser's prefers-color-scheme (categories.global.colorSchemeMode = "DYNAMIC"). Settings: cognito/branding.json
# (colors are RRGGBBAA hex). Assets: spider logo in the form (light/dark) and the grid + web page background (light/dark).
# Fonts and text are not customizable in managed login. Request size limit is 2 MB; these assets total ~50 KB.
locals {
  managed_login_clients = {
    web = aws_cognito_user_pool_client.web.id
    mcp = aws_cognito_user_pool_client.mcp.id
  }
  managed_login_assets = [
    # One mid-tone logo (coral wordmark, teal legs) that is legible on both the light and the dark card.
    { category = "FORM_LOGO", color_mode = "DYNAMIC", extension = "PNG", file = "logo-neutral.png" },
    { category = "PAGE_BACKGROUND", color_mode = "LIGHT", extension = "SVG", file = "background-light.svg" },
    { category = "PAGE_BACKGROUND", color_mode = "DARK", extension = "SVG", file = "background-dark.svg" },
  ]
}

resource "aws_cognito_managed_login_branding" "client" {
  for_each     = local.managed_login_clients
  user_pool_id = aws_cognito_user_pool.this.id
  client_id    = each.value

  # Round-trip through jsondecode so formatting/float spelling (12.0 vs 12) never shows as a diff.
  settings = jsonencode(jsondecode(file("${path.module}/cognito/branding.json")))

  dynamic "asset" {
    for_each = local.managed_login_assets
    content {
      category   = asset.value.category
      color_mode = asset.value.color_mode
      extension  = asset.value.extension
      bytes      = filebase64("${path.module}/cognito/${asset.value.file}")
    }
  }
}
