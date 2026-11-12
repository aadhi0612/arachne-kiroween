variable "region" {
  type    = string
  default = "us-east-1"
}

variable "account_id" {
  type        = string
  description = "Guard rail: the provider refuses to run against any other account."
  default     = "471112802887"
}

variable "name" {
  type    = string
  default = "arachne-mvp"
}

variable "vpc_cidr" {
  type    = string
  default = "10.20.0.0/16"
}

############ Container image ############
variable "image_tag" {
  type        = string
  description = "Tag (or digest suffix) of the image in the ECR repo this module creates. Image is NOT built/pushed yet."
  default     = "placeholder"
}

variable "api_desired_count" {
  type        = number
  description = "Keep 0 until an image is pushed, or the service crash-loops. Scale to 0 between demos to save cost."
  default     = 0
}

variable "worker_desired_count" {
  type        = number
  description = "The worker polls Postgres every 2s, which keeps Aurora from auto-pausing. Scale to 0 when idle."
  default     = 0
}

variable "cpu_architecture" {
  type        = string
  description = "Must match the pushed image (X86_64 or ARM64)."
  default     = "X86_64"
}

############ App config (non-secret) ############
variable "oidc_issuer" {
  type        = string
  description = "OIDC issuer URL. REQUIRED by the API at startup. No IdP is provisioned by this module (TODO: Cognito or hosted devidp)."
}

variable "oidc_jwks_uri" {
  type        = string
  description = "JWKS URI of the issuer. REQUIRED by the API at startup."
}

variable "public_url" {
  type        = string
  description = "Public base URL of the API (also the OAuth audience). Empty = https://<alb-dns-name>."
  default     = ""
}

variable "oidc_client_id" {
  type        = string
  description = "Browser login client id. Empty disables browser login (bearer-token API only)."
  default     = ""
}

variable "oidc_authorize_url" {
  type    = string
  default = ""
}

variable "oidc_token_url" {
  type    = string
  default = ""
}

variable "llm_provider" {
  type        = string
  description = "mock | anthropic | bedrock. Non-mock values need extra secrets/IAM not in this MVP module."
  default     = "mock"
}

variable "scm" {
  type        = string
  description = "local | github. github needs a github_token secret not created here."
  default     = "local"
}

variable "registry_url" {
  type        = string
  description = "Package registry mirror URL. Empty = app default (compose-only host, will not resolve in AWS)."
  default     = ""
}

############ Database ############
variable "db_min_acu" {
  type        = number
  description = "0 enables auto-pause (scale to zero). Only pauses when there are no connections."
  default     = 0
}

variable "db_max_acu" {
  type    = number
  default = 2
}

variable "db_auto_pause_seconds" {
  type    = number
  default = 600
}

variable "db_engine_major" {
  type        = string
  description = "Aurora PostgreSQL major version; latest minor is resolved at plan time. Auto-pause needs >= 16.3 / 15.7 / 14.12 / 13.15."
  default     = "16"
}

############ TLS / UI ############
variable "certificate_arn" {
  type        = string
  description = "Real ACM cert for the ALB. Empty = import a self-signed cert (browser warning; demo only)."
  default     = ""
}

variable "ui_source_dir" {
  type        = string
  description = "Local dir synced to the UI bucket (output ui_sync_command). Placeholder until the UI task lands."
  default     = "remediation-framework/src/remediation/api/public"
}

############ Cost + alerting ############
variable "alert_email" {
  type        = string
  description = "Budget + alarm notifications. TODO(owner): set your real address in a (gitignored) tfvars file."
  default     = "owner@example.com"
}

variable "monthly_budget_usd" {
  type        = number
  description = "Alert-only budget (no enforcement/spend cap, per owner directive)."
  default     = 100
}
