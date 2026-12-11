# Account-level quick wins from the CIS AWS Foundations Benchmark. Each one is a single
# account setting, free, and does not touch any workload. Each can be switched off with
# a variable, so a finding can be accepted (in registers/risk-register.yml) instead of fixed.
#
# Regional settings use the provider v6 per-resource `region` argument, so one module
# call covers every Region in var.regions without provider aliases.

# Blocks public ACLs and public bucket policies on every bucket in the account, including
# buckets created later.
resource "aws_s3_account_public_access_block" "this" {
  count = var.s3_account_public_access_block ? 1 : 0

  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

# New EBS volumes and snapshot copies are encrypted with the AWS managed key.
resource "aws_ebs_encryption_by_default" "this" {
  for_each = var.ebs_default_encryption ? toset(var.regions) : toset([])

  region  = each.value
  enabled = true
}

# IAM Access Analyzer (external access, account zone of trust) is free and flags any
# resource shared outside the account.
resource "aws_accessanalyzer_analyzer" "this" {
  for_each = var.access_analyzer ? toset(var.regions) : toset([])

  region        = each.value
  analyzer_name = "${var.name_prefix}access-analyzer"
  type          = "ACCOUNT"

  tags = merge(var.tags, { Owner = var.owner })
}

# The lab has no IAM users (people sign in through IAM Identity Center), but the policy
# still applies if anyone ever creates one. Values follow CIS: 14+ characters, 24 remembered.
resource "aws_iam_account_password_policy" "this" {
  count = var.iam_password_policy ? 1 : 0

  minimum_password_length        = 14
  password_reuse_prevention      = 24
  require_lowercase_characters   = true
  require_uppercase_characters   = true
  require_numbers                = true
  require_symbols                = true
  allow_users_to_change_password = true
  max_password_age               = 0
}
