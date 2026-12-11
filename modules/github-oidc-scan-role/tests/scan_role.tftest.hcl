mock_provider "aws" {
  mock_resource "aws_iam_openid_connect_provider" {
    defaults = {
      arn = "arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"
    }
  }
  mock_data "aws_iam_openid_connect_provider" {
    defaults = {
      arn = "arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"
    }
  }
}

variables {
  github_repo = "Mannraj5/Project-11-AWS-CIS-Posture-Assessment"
  owner       = "manraj"
}

run "trust_is_main_branch_only" {
  command = apply

  assert {
    condition = jsondecode(aws_iam_role.scan.assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:sub"] == [
      "repo:Mannraj5/Project-11-AWS-CIS-Posture-Assessment:ref:refs/heads/main",
    ]
    error_message = "Only the main branch may assume the scan role."
  }

  assert {
    condition     = jsondecode(aws_iam_role.scan.assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:aud"] == "sts.amazonaws.com"
    error_message = "The audience must be pinned to STS."
  }

  assert {
    condition     = !can(jsondecode(aws_iam_role.scan.assume_role_policy).Statement[0].Condition.StringLike)
    error_message = "No StringLike (wildcard) conditions in the trust policy."
  }
}

run "audit_policies_only_and_short_sessions" {
  command = plan

  assert {
    condition = toset(keys(aws_iam_role_policy_attachment.audit)) == toset([
      "arn:aws:iam::aws:policy/SecurityAudit",
      "arn:aws:iam::aws:policy/job-function/ViewOnlyAccess",
    ])
    error_message = "The scan role gets SecurityAudit and ViewOnlyAccess, nothing else."
  }

  assert {
    condition     = aws_iam_role.scan.max_session_duration == 3600
    error_message = "Sessions must last one hour at most."
  }
}

run "data_reads_denied" {
  command = apply

  assert {
    condition     = contains(jsondecode(aws_iam_role_policy.no_data_reads.policy).Statement[0].Action, "s3:GetObject")
    error_message = "S3 object reads must be denied."
  }

  assert {
    condition     = contains(jsondecode(aws_iam_role_policy.no_data_reads.policy).Statement[0].Action, "secretsmanager:GetSecretValue")
    error_message = "Secret values must be denied."
  }
}

run "immutable_subjects_include_ids" {
  command = apply

  variables {
    github_owner_id = "224984902"
    github_repo_id  = "1"
  }

  assert {
    condition = jsondecode(aws_iam_role.scan.assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:sub"] == [
      "repo:Mannraj5@224984902/Project-11-AWS-CIS-Posture-Assessment@1:ref:refs/heads/main",
    ]
    error_message = "With IDs set, subjects must use GitHub's immutable owner@id/repo@id form."
  }
}

run "existing_provider_is_looked_up" {
  command = apply

  variables {
    create_oidc_provider = false
  }

  assert {
    condition     = length(aws_iam_openid_connect_provider.github) == 0
    error_message = "No second provider when the account already has one."
  }
}

run "pull_requests_rejected" {
  command = plan

  variables {
    allowed_subjects = ["ref:refs/heads/main", "pull_request"]
  }

  expect_failures = [var.allowed_subjects]
}

run "wildcards_rejected" {
  command = plan

  variables {
    allowed_subjects = ["ref:refs/heads/*"]
  }

  expect_failures = [var.allowed_subjects]
}
