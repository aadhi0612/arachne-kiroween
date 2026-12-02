############ Private repositories: scans (API) and fix jobs (CodeBuild) clone with the connection's own token ############
# Off by default (var.private_repos). The CodeBuild role can read NO tenant secret. For each private job the dispatcher
# assumes this role with a per-job SESSION POLICY naming that one secret (15 minutes) and hands the temporary
# credentials to that build only (remediation.dispatcher.clone_env; remediation.clone_credentials.JobScopedCredentials).
variable "private_repos" {
  type        = bool
  description = "ARACHNE_PRIVATE_REPOS: scan and fix private repositories with the connection's token. false = public only."
  default     = false
}

locals {
  tenant_scm_secrets = "arn:aws:secretsmanager:${var.region}:${var.account_id}:secret:remediation/tenants/*/scm/*"
}

data "aws_iam_policy_document" "tenant_reader_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = [aws_iam_role.dispatcher.arn]
    }
  }
}

resource "aws_iam_role" "tenant_secret_reader" {
  count                = var.private_repos ? 1 : 0
  name                 = "${local.p}-tenant-secret-reader"
  assume_role_policy   = data.aws_iam_policy_document.tenant_reader_trust.json
  max_session_duration = 3600
}

resource "aws_iam_role_policy" "tenant_secret_reader" {
  count = var.private_repos ? 1 : 0
  name  = "read-scm-secret"
  role  = aws_iam_role.tenant_secret_reader[0].id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = local.tenant_scm_secrets }]
  })
}

# The dispatcher: assume the reader role, and renew an expiring GitLab/Bitbucket sign-in (read the OAuth app, read and
# write the person's link and the connection copies) before it hands out a token.
resource "aws_iam_role_policy" "dispatcher_private" {
  count = var.private_repos ? 1 : 0
  name  = "private-repo-clone"
  role  = aws_iam_role.dispatcher.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Sid = "AssumeReader", Effect = "Allow", Action = "sts:AssumeRole", Resource = aws_iam_role.tenant_secret_reader[0].arn },
      { Sid = "SchemeRefresh", Effect = "Allow", Action = ["secretsmanager:GetSecretValue", "secretsmanager:PutSecretValue"], Resource = local.tenant_scm_secrets },
      { Sid = "OAuthApps", Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = [
        aws_secretsmanager_secret.app["gitlab_oauth_client_id"].arn, aws_secretsmanager_secret.app["gitlab_oauth_client_secret"].arn,
      aws_secretsmanager_secret.app["bitbucket_oauth_client_id"].arn, aws_secretsmanager_secret.app["bitbucket_oauth_client_secret"].arn] },
    ]
  })
}

locals {
  private_api_env = var.private_repos ? { CLONE_REFRESH = "1" } : {}
  private_env     = var.private_repos ? { ARACHNE_PRIVATE_REPOS = "1" } : {}
  private_worker_env = var.private_repos ? {
    ARACHNE_PRIVATE_REPOS                     = "1"
    CLONE_REFRESH                             = "1"
    PUBLIC_URL                                = local.public_url
    TENANT_SECRET_READER_ROLE_ARN             = aws_iam_role.tenant_secret_reader[0].arn
    AWS_ACCOUNT_ID                            = var.account_id
    GITLAB_OAUTH_CLIENT_ID_SECRET_NAME        = local.secret_name.gitlab_oauth_client_id
    GITLAB_OAUTH_CLIENT_SECRET_SECRET_NAME    = local.secret_name.gitlab_oauth_client_secret
    BITBUCKET_OAUTH_CLIENT_ID_SECRET_NAME     = local.secret_name.bitbucket_oauth_client_id
    BITBUCKET_OAUTH_CLIENT_SECRET_SECRET_NAME = local.secret_name.bitbucket_oauth_client_secret
  } : {}
}
