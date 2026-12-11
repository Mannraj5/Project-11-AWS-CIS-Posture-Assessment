variable "mgmt_account_id" {
  description = "Management account ID. Keep it in terraform.tfvars (gitignored)."
  type        = string
}

variable "dev_account_id" {
  description = "harbourline-dev account ID."
  type        = string
}

variable "prod_account_id" {
  description = "harbourline-prod account ID."
  type        = string
}

variable "mgmt_profile" {
  description = "AWS CLI SSO profile (Admin, temporary) for the management account."
  type        = string
  default     = "p11-admin-mgmt"
}

variable "dev_profile" {
  description = "AWS CLI SSO profile (Admin, temporary) for harbourline-dev."
  type        = string
  default     = "p11-admin-dev"
}

variable "prod_profile" {
  description = "AWS CLI SSO profile (Admin, temporary) for harbourline-prod."
  type        = string
  default     = "p11-admin-prod"
}

variable "regions" {
  description = "Regions for regional settings, per account. The SCP allows Sydney only in member accounts."
  type        = map(list(string))
  default = {
    mgmt = ["ap-southeast-2"]
    dev  = ["ap-southeast-2"]
    prod = ["ap-southeast-2"]
  }
}

variable "owner" {
  description = "Owner tag."
  type        = string
  default     = "manraj"
}
