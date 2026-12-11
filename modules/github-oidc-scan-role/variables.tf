variable "github_repo" {
  description = "owner/name of the only repo allowed to assume the role."
  type        = string

  validation {
    condition     = can(regex("^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$", var.github_repo))
    error_message = "Use owner/name, with no wildcards."
  }
}

variable "github_owner_id" {
  description = "Numeric GitHub user/org ID, for repos with immutable OIDC subjects. Set together with github_repo_id."
  type        = string
  default     = null

  validation {
    condition     = var.github_owner_id == null || can(regex("^[0-9]+$", var.github_owner_id))
    error_message = "github_owner_id must be the numeric ID."
  }
}

variable "github_repo_id" {
  description = "Numeric GitHub repository ID, for repos with immutable OIDC subjects. null = name-only subjects."
  type        = string
  default     = null

  validation {
    condition     = var.github_repo_id == null || can(regex("^[0-9]+$", var.github_repo_id))
    error_message = "github_repo_id must be the numeric ID."
  }

  validation {
    condition     = (var.github_repo_id == null) == (var.github_owner_id == null)
    error_message = "Set github_owner_id and github_repo_id together, or neither."
  }
}

variable "allowed_subjects" {
  description = "OIDC subject suffixes allowed. Default: the main branch only."
  type        = list(string)
  default     = ["ref:refs/heads/main"]

  validation {
    condition     = alltrue([for s in var.allowed_subjects : !strcontains(s, "*")])
    error_message = "Wildcards are not allowed in OIDC subjects."
  }

  validation {
    condition     = !contains(var.allowed_subjects, "pull_request")
    error_message = "Pull requests must not get scan credentials."
  }
}

variable "role_name" {
  description = "IAM role name."
  type        = string
  default     = "p11-github-prowler-scan"
}

variable "create_oidc_provider" {
  description = "false if the account already has the GitHub OIDC provider (Project 10 created it in dev and management)."
  type        = bool
  default     = true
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
