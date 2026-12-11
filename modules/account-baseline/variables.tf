variable "regions" {
  description = "Regions for the regional settings. The lab's SCP allows ap-southeast-2 only in member accounts."
  type        = list(string)
  default     = ["ap-southeast-2"]

  validation {
    condition     = length(var.regions) > 0
    error_message = "At least one Region."
  }
}

variable "name_prefix" {
  description = "Prefix for named resources."
  type        = string
  default     = "p11-"
}

variable "s3_account_public_access_block" {
  description = "Turn on S3 Block Public Access for the whole account."
  type        = bool
  default     = true
}

variable "ebs_default_encryption" {
  description = "Encrypt new EBS volumes by default in each Region."
  type        = bool
  default     = true
}

variable "access_analyzer" {
  description = "Create an IAM Access Analyzer (account) in each Region."
  type        = bool
  default     = true
}

variable "iam_password_policy" {
  description = "Set the CIS IAM password policy."
  type        = bool
  default     = true
}

variable "support_role" {
  description = "Create the AWS Support role (CIS 2.15)."
  type        = bool
  default     = true
}

variable "support_trusted_account_id" {
  description = "Account allowed to assume the support role (the management account)."
  type        = string
  default     = null

  validation {
    condition     = var.support_trusted_account_id == null || can(regex("^[0-9]{12}$", var.support_trusted_account_id))
    error_message = "A 12-digit account ID."
  }
}

variable "owner" {
  description = "Owner tag."
  type        = string
}

variable "tags" {
  description = "Extra tags."
  type        = map(string)
  default     = {}
}
