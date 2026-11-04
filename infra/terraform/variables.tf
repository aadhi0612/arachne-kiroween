variable "region" {
  type    = string
  default = "us-east-1"
}
variable "name" {
  type    = string
  default = "remediation"
}
variable "vpc_id" {
  type = string
}
variable "private_subnet_ids" {
  type = list(string)
}
variable "image_uri" {
  type        = string
  description = "ECR image for the orchestrator/worker (pin by digest)."
}
variable "oidc_issuer" {
  type = string
}
variable "oidc_audience" {
  type = string
}
variable "registry_mirror_cidr" {
  type        = string
  description = "CIDR of the package registry mirror (CodeArtifact/Artifactory VPC endpoint). Sandbox egress is limited to this on 443."
}
variable "bedrock_model_arns" {
  type        = list(string)
  description = "Foundation-model / inference-profile ARNs the orchestrator may invoke."
}
variable "tenants" {
  description = "Pooled tenancy: one entry per tenant -> own KMS key, own secret namespace, own concurrency cap."
  type        = map(object({ max_concurrency = number }))
  default     = { demo = { max_concurrency = 2 } }
}
variable "audit_retention_days" {
  type    = number
  default = 365
}
variable "alarm_email" {
  type    = string
  default = ""
}
variable "db_instance_class" {
  type    = string
  default = "db.t4g.medium"
}
