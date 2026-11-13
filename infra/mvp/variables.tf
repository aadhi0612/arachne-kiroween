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

############ App config (non-secret) ############
variable "domain_name" {
  type        = string
  description = "Planned public hostname (zone apex of route53_zone_id). No DNS record points at it yet (see dns.tf)."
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
