terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.70" }
  }
}

provider "aws" {
  region = var.region
  default_tags { tags = { app = "remediation-platform", managed_by = "terraform" } }
}

data "aws_caller_identity" "me" {}
data "aws_partition" "p" {}
