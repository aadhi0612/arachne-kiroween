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
  description = "A running worker (or api/mcp, which hold DB pools) keeps Aurora from auto-pausing. Scale to 0 when idle."
  default     = 0
}

variable "mcp_desired_count" {
  type        = number
  description = "MCP server (POST /mcp). Keep 0 until an image is pushed; no token issuer exists for it yet (see report)."
  default     = 0
}

variable "worker_max_poll_seconds" {
  type        = number
  description = "Idle backoff cap for the worker poll (2s doubling). Above db_auto_pause_seconds the DB can pause while only the worker runs, at the cost of that much job pickup latency."
  default     = 60
}

variable "cpu_architecture" {
  type        = string
  description = "Must match the pushed image (X86_64 or ARM64)."
  default     = "X86_64"
}

############ App config (non-secret) ############
variable "domain_name" {
  type        = string
  description = "The one public hostname for UI + API + MCP (zone apex of route53_zone_id)."
  default     = "arachne.withaadhi.com"
}

variable "route53_zone_id" {
  type        = string
  description = "Existing public hosted zone for domain_name (not created or managed here)."
  default     = "Z0755808VG3P6F2YAX3T"
}

variable "cognito_domain_prefix" {
  type        = string
  description = "Cognito hosted-UI prefix (<prefix>.auth.<region>.amazoncognito.com); must be unique in the region."
  default     = "arachne-withaadhi"
}

variable "mcp_client_callback_urls" {
  type        = list(string)
  description = "Redirect URIs for the public MCP (native/CLI) Cognito client. Cognito matches exactly (no wildcard loopback ports)."
  default     = ["http://localhost:8976/callback"]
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
