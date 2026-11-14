# MVP, pay-per-use only: Cognito, ACM/Route53, Secrets Manager, Amplify Hosting (static UI), DynamoDB (on-demand),
# one container-image Lambda behind an API Gateway HTTP API, one CloudFront distribution unifying UI + API on
# var.domain_name, ECR for the image, alert-only budget. No VPC/NAT/ALB/RDS.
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
  # The single public origin: CloudFront (cloudfront.tf, apex record in dns.tf). Cognito callback/logout URLs, the MCP
  # resource-server identifier and the Lambda's PUBLIC_URL are built from it.
  public_url = "https://${var.domain_name}"
}
