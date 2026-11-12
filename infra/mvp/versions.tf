# MVP deploy (Postgres backend). Phase 2 (DynamoDB/AgentCore) lives elsewhere; see docs/superpowers/specs.
# OWNER-GATED: nothing here has been planned or applied. See .superpowers/mvp/infra-report.md.
terraform {
  required_version = ">= 1.6"
  required_providers {
    aws    = { source = "hashicorp/aws", version = "~> 6.0" }
    random = { source = "hashicorp/random", version = "~> 3.6" }
    tls    = { source = "hashicorp/tls", version = "~> 4.0" }
  }

  # State holds generated passwords, DB URLs and the self-signed TLS key in plaintext.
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

data "aws_partition" "p" {}
data "aws_availability_zones" "azs" { state = "available" }

locals {
  p   = var.name
  azs = slice(data.aws_availability_zones.azs.names, 0, 2)
}
