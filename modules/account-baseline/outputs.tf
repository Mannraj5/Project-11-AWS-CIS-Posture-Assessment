output "settings" {
  description = "Which quick wins this account has, for the README table."
  value = {
    s3_account_public_access_block = var.s3_account_public_access_block
    ebs_default_encryption         = var.ebs_default_encryption ? var.regions : []
    access_analyzer                = var.access_analyzer ? var.regions : []
    iam_password_policy            = var.iam_password_policy
    support_role                   = var.support_role
  }
}
