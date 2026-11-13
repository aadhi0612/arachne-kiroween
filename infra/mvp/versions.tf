# MVP shared, pay-per-use pieces only: Cognito, ACM/Route53, Secrets Manager, Amplify Hosting (static UI), budget.
# Compute (VPC/ECS/ALB/Aurora/ECR) was removed for cost; the serverless API (API Gateway/Lambda/DynamoDB) is separate.
# OWNER-GATED: nothing here has been applied. See .superpowers/mvp/infra-report.md.
terraform {
  required_version = ">= 1.6"
  required_providers {
    aws    = { source = "hashicorp/aws", version = "~> 6.0" }
    random = { source = "hashicorp/random", version = "~> 3.6" }
  }

  # State holds generated secrets and the Cognito app-client secret in plaintext.
  # Before the first plan, bootstrap an encrypted, versioned S3 bucket (owner-gated) and uncomment:
  # backend "s3" {
  #   bucket       = "<state-bucket>"
  #   key          = "arachne/mvp/terraform.tfstate"
  #   region       = "us-east-1"
  #   encrypt      = true
  #   use_lockfile = true
  # }
}

provider "aws" {
  region              = var.region
  allowed_account_ids = [var.account_id]
  default_tags { tags = { app = var.name, env = "mvp", managed_by = "terraform" } }
}

locals {
  p = var.name
  # Planned single public origin. NO TARGET YET: no DNS record points here (see dns.tf); Cognito callback/logout URLs
  # and the MCP resource-server identifier are built from it.
  public_url = "https://${var.domain_name}"
}
