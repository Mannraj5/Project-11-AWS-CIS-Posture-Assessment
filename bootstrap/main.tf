# Run once, from your PC, signed in through IAM Identity Center (Admin permission set,
# 1 hour, removed after). Creates the read-only scan role in each of the three accounts,
# which the weekly GitHub Actions scan assumes with OIDC. Nothing else.
#
# State stays local (gitignored): three IAM roles do not justify a state bucket, and this
# config changes only if the trust or the policies change. The E: backup holds a copy.

terraform {
  required_version = ">= 1.10"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

provider "aws" {
  alias               = "mgmt"
  region              = "ap-southeast-2"
  profile             = var.mgmt_profile
  allowed_account_ids = [var.mgmt_account_id]
  default_tags { tags = local.tags }
}

provider "aws" {
  alias               = "dev"
  region              = "ap-southeast-2"
  profile             = var.dev_profile
  allowed_account_ids = [var.dev_account_id]
  default_tags { tags = local.tags }
}

provider "aws" {
  alias               = "prod"
  region              = "ap-southeast-2"
  profile             = var.prod_profile
  allowed_account_ids = [var.prod_account_id]
  default_tags { tags = local.tags }
}

locals {
  tags = {
    Project   = "project-11-aws-cis-posture-assessment"
    ManagedBy = "terraform-bootstrap"
    Owner     = var.owner
  }
}

module "scan_role_mgmt" {
  source    = "../modules/github-oidc-scan-role"
  providers = { aws = aws.mgmt }

  github_repo          = var.github_repo
  github_owner_id      = var.github_owner_id
  github_repo_id       = var.github_repo_id
  create_oidc_provider = var.create_oidc_provider["mgmt"]
  owner                = var.owner
}

module "scan_role_dev" {
  source    = "../modules/github-oidc-scan-role"
  providers = { aws = aws.dev }

  github_repo          = var.github_repo
  github_owner_id      = var.github_owner_id
  github_repo_id       = var.github_repo_id
  create_oidc_provider = var.create_oidc_provider["dev"]
  owner                = var.owner
}

module "scan_role_prod" {
  source    = "../modules/github-oidc-scan-role"
  providers = { aws = aws.prod }

  github_repo          = var.github_repo
  github_owner_id      = var.github_owner_id
  github_repo_id       = var.github_repo_id
  create_oidc_provider = var.create_oidc_provider["prod"]
  owner                = var.owner
}
