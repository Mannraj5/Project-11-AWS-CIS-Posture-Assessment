# The quick wins chosen in registers/risk-register.yml (decision: fix), applied to all
# three accounts from your PC with a temporary Admin session. Anything accepted in the
# register is switched off here with the matching variable, so code and register agree
# (tests/test_register.py checks that).
#
# State stays local (gitignored), same reasoning as bootstrap/.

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
    ManagedBy = "terraform-remediation"
    Owner     = var.owner
  }
}

module "baseline_mgmt" {
  source    = "../modules/account-baseline"
  providers = { aws = aws.mgmt }

  owner                      = var.owner
  regions                    = var.regions["mgmt"]
  support_trusted_account_id = var.mgmt_account_id
}

module "baseline_dev" {
  source    = "../modules/account-baseline"
  providers = { aws = aws.dev }

  owner                      = var.owner
  regions                    = var.regions["dev"]
  support_trusted_account_id = var.mgmt_account_id
}

module "baseline_prod" {
  source    = "../modules/account-baseline"
  providers = { aws = aws.prod }

  owner                      = var.owner
  regions                    = var.regions["prod"]
  support_trusted_account_id = var.mgmt_account_id
}
