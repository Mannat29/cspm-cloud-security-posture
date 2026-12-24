# ──────────────────────────────────────────────────────────────────────────────
# CSPM Lab — Insecure baseline
# 40 deliberate misconfigurations across S3, IAM, EC2/SG, RDS, CloudTrail
# ──────────────────────────────────────────────────────────────────────────────

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.region
}

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}
