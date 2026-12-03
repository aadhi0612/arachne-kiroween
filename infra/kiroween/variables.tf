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
  default = "arachne-kiro"
}

############ App config (non-secret) ############
variable "domain_name" {
  type        = string
  description = "Planned public hostname (zone apex of route53_zone_id). No DNS record points at it yet (see dns.tf)."
  default     = "kiroween.withaadhi.com"
}

variable "route53_zone_id" {
  type        = string
  description = "Existing public hosted zone for domain_name (not created or managed here)."
  default     = "Z03812863TZ48DQ85ESN"
}

variable "cognito_domain_prefix" {
  type        = string
  description = "Cognito hosted-UI prefix (<prefix>.auth.<region>.amazoncognito.com); must be unique in the region."
  default     = "kiroween-withaadhi"
}

variable "mcp_client_callback_urls" {
  type        = list(string)
  description = "Redirect URIs for the public MCP (native/CLI) Cognito client. Cognito matches exactly (no wildcard loopback ports)."
  default     = ["http://localhost:8976/callback"]
}

############ Backend (Lambda + DynamoDB) ############
variable "image_tag" {
  type        = string
  description = "Tag (or @sha256 digest suffix) of the Lambda image in the ECR repo. The image must be pushed BEFORE the function is created (two-phase first apply, see lambda.tf)."
}

variable "arachne_env" {
  type        = string
  description = "DynamoDB table prefix arachne-<env>-* (the app's ARACHNE_ENV)."
  default     = "kiro"
}

variable "lambda_memory_mb" {
  type        = number
  description = "API Lambda memory (CPU scales with it). 2048: repository scans in the API (MCP repos_affected) are CPU-bound and peak near 850 MB."
  default     = 2048
}

variable "worker_memory_mb" {
  type        = number
  description = "Worker Lambda memory. The daily advisory_sync holds one OSV all.zip (npm is the largest) plus its records in memory."
  default     = 2048
}

variable "worker_timeout_seconds" {
  type        = number
  description = "Worker Lambda timeout (Lambda maximum 900). Ticks take seconds; the daily advisory_sync takes minutes."
  default     = 900
}

variable "advisory_refresh_seconds" {
  type        = number
  description = "How often the API re-checks the advisory feed's manifest.json (shards reload only when its version changed)."
  default     = 3600
}

variable "api_throttle_rate" {
  type        = number
  description = "API Gateway steady-state requests/second across all clients (cost and abuse ceiling)."
  default     = 20
}

variable "api_throttle_burst" {
  type    = number
  default = 50
}

variable "enable_github_scm" {
  type        = bool
  description = "SCM=github (real PRs; reads the bare-named `github_token` secret, which must exist). false = SCM=local."
  default     = false
}

############ Fix jobs (CodeBuild, codebuild.tf) ############
variable "job_image_tag" {
  type        = string
  description = "Tag of the fix-job runner image (docker/Dockerfile.codebuild) in the job-runner ECR repo; null = image_tag."
  default     = null
}

variable "toolchain_tag" {
  type        = string
  description = "Toolchain images are <toolchains repo>:<toolchain>-<toolchain_tag> (docker/toolchains/*.Dockerfile)."
  default     = "v1"
}

variable "fix_job_concurrency" {
  type        = number
  description = "Max concurrent fix-job builds (cost ceiling; the per-tenant max_concurrency still applies at claim)."
  default     = 2
}

variable "fix_job_compute_type" {
  type        = string
  description = "CodeBuild compute for a fix job. MEDIUM (4 vCPU / 7 GB): each sandbox container is capped at 4 GB."
  default     = "BUILD_GENERAL1_MEDIUM"
}

variable "worker_reserved_concurrency" {
  type        = number
  description = "Reserved concurrency of the worker Lambda (worker.tf). 1 serialises the dispatcher's build-capacity check; it is carved out of the account's unreserved pool, which must stay >= 10, so a new account with a quota of 10 must raise the quota first (or set -1 = unreserved, accepting the capacity race)."
  default     = 1
}

############ Cost + alerting ############
variable "alert_email" {
  type        = string
  description = "Budget notifications. TODO(owner): set your real address in a (gitignored) tfvars file."
  default     = "owner@example.com"
}

variable "monthly_budget_usd" {
  type        = number
  description = "Alert-only budget (no enforcement/spend cap, per owner directive)."
  default     = 100
}

############ Amplify Hosting (static UI) ############
variable "amplify_repository" {
  type        = string
  description = "HTTPS URL of the GitHub repo Amplify builds from (not the local SSH alias)."
  default     = "https://github.com/aadhi0612/remediation-ai"
}

variable "amplify_branch" {
  type        = string
  description = "Branch Amplify builds. Must contain remediation-framework/src/remediation/api/web/ (today only the unpushed feature/accounts-billing-scm-ui branch does)."
  default     = "production-grade"
}

variable "github_access_token" {
  type        = string
  description = "GitHub PAT used ONCE by CreateApp to bind the Amplify GitHub App (installed beforehand) to the repo. Pass via TF_VAR_github_access_token; never commit. Still lands in state. null = create the app unconnected and connect the repo in the console."
  default     = null
  sensitive   = true
  nullable    = true
}

variable "github_allowed_repo" {
  type        = string
  description = "The single repo GitHubGuard allows writes to (owner/repo). Must be PUBLIC for fix jobs: the build never receives a GitHub token."
  default     = "aadhi0612/arachne-demo"
}
