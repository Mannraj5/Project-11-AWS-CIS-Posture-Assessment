mock_provider "aws" {}

variables {
  owner                      = "manraj"
  support_trusted_account_id = "111111111111"
}

run "all_quick_wins_on_by_default" {
  command = plan

  assert {
    condition     = length(aws_s3_account_public_access_block.this) == 1
    error_message = "Account-level S3 Block Public Access must be on by default."
  }

  assert {
    condition = alltrue([
      aws_s3_account_public_access_block.this[0].block_public_acls,
      aws_s3_account_public_access_block.this[0].ignore_public_acls,
      aws_s3_account_public_access_block.this[0].block_public_policy,
      aws_s3_account_public_access_block.this[0].restrict_public_buckets,
    ])
    error_message = "All four Block Public Access settings must be true."
  }

  assert {
    condition     = aws_ebs_encryption_by_default.this["ap-southeast-2"].enabled
    error_message = "EBS default encryption must be on in Sydney."
  }

  assert {
    condition     = aws_accessanalyzer_analyzer.this["ap-southeast-2"].type == "ACCOUNT"
    error_message = "One account analyzer in Sydney."
  }
}

run "password_policy_meets_cis" {
  command = plan

  assert {
    condition     = aws_iam_account_password_policy.this[0].minimum_password_length >= 14
    error_message = "CIS: minimum length 14 or more."
  }

  assert {
    condition     = aws_iam_account_password_policy.this[0].password_reuse_prevention >= 24
    error_message = "CIS: remember 24 passwords."
  }
}

run "one_setting_per_region" {
  command = plan

  variables {
    regions = ["ap-southeast-2", "us-east-1"]
  }

  assert {
    condition     = length(aws_ebs_encryption_by_default.this) == 2 && length(aws_accessanalyzer_analyzer.this) == 2
    error_message = "Each Region gets its own setting."
  }

  assert {
    condition     = aws_ebs_encryption_by_default.this["us-east-1"].region == "us-east-1"
    error_message = "The per-resource region argument must be set."
  }
}

run "accepted_findings_can_be_switched_off" {
  command = plan

  variables {
    access_analyzer     = false
    iam_password_policy = false
  }

  assert {
    condition     = length(aws_accessanalyzer_analyzer.this) == 0 && length(aws_iam_account_password_policy.this) == 0
    error_message = "A switched-off quick win creates nothing."
  }
}

run "no_regions_rejected" {
  command = plan

  variables {
    regions = []
  }

  expect_failures = [var.regions]
}

run "support_role_trusts_management_only" {
  command = plan

  assert {
    condition     = jsondecode(aws_iam_role.support[0].assume_role_policy).Statement[0].Principal.AWS == "arn:aws:iam::111111111111:root"
    error_message = "Only the management account may assume the support role."
  }

  assert {
    condition     = aws_iam_role_policy_attachment.support[0].policy_arn == "arn:aws:iam::aws:policy/AWSSupportAccess"
    error_message = "The support role gets AWSSupportAccess only."
  }
}

run "support_role_needs_a_valid_account" {
  command = plan

  variables {
    support_trusted_account_id = "mgmt"
  }

  expect_failures = [var.support_trusted_account_id]
}
