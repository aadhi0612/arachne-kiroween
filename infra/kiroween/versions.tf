# KIROWEEN STACK: a complete, separate copy of infra/mvp (own state key, own names, own Cognito/Lambda/DynamoDB/API/CloudFront)
# serving kiroween.withaadhi.com from the parent zone withaadhi.com. arachne.withaadhi.com (infra/mvp) is not touched.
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

  # State holds generated secrets and the Cognito app-client secret in plaintext, so the bucket is private,
  # encrypted, versioned and TLS-only. It was created once by hand (it cannot manage itself):
  #   aws s3api create-bucket --bucket arachne-mvp-<account>-tfstate  (+ public-access-block, versioning, SSE, TLS policy)
  # Locking uses a lock file in the same bucket (use_lockfile), so no extra table is needed.
  backend "s3" {
    bucket       = "arachne-mvp-471112802887-tfstate"
    key          = "arachne/kiroween/terraform.tfstate"
    region       = "us-east-1"
    encrypt      = true
    use_lockfile = true
  }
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
