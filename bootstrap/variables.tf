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

variable "create_oidc_provider" {
  description = "Per account: false where the GitHub OIDC provider already exists (Project 10 made it in mgmt and dev)."
  type        = map(bool)
  default = {
    mgmt = false
    dev  = false
    prod = true
  }
}

variable "github_repo" {
  description = "owner/name of the repo whose main branch may assume the scan roles."
  type        = string
  default     = "Mannraj5/Project-11-AWS-CIS-Posture-Assessment"
}

variable "github_owner_id" {
  description = "Numeric GitHub owner ID (immutable OIDC subjects). Public, not a secret."
  type        = string
  default     = "224984902"
}

variable "github_repo_id" {
  description = "Numeric GitHub repo ID: gh api repos/<owner>/<name> --jq .id. Public, not a secret."
  type        = string
  default     = "1492163304"
}

variable "owner" {
  description = "Owner tag."
  type        = string
  default     = "manraj"
}
