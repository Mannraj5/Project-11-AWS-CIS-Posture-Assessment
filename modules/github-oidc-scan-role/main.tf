# A read-only role that the weekly GitHub Actions job assumes with OIDC to run Prowler.
# No access keys exist anywhere: GitHub issues a short-lived token per job, AWS checks
# it against the trust policy below, and the session lasts one hour at most.

locals {
  github_issuer = "token.actions.githubusercontent.com"

  # Repos with GitHub's immutable subjects send owner and repo IDs as well:
  #   repo:<owner>@<owner_id>/<name>@<repo_id>:<ref>
  # A deleted-and-recreated repo with the same name gets a new ID, so it no longer matches.
  repo_owner = split("/", var.github_repo)[0]
  repo_name  = split("/", var.github_repo)[1]
  sub_prefix = (
    var.github_repo_id == null
    ? "repo:${var.github_repo}"
    : "repo:${local.repo_owner}@${var.github_owner_id}/${local.repo_name}@${var.github_repo_id}"
  )

  # Main branch only: the scheduled run and manual runs from main. Pull requests never
  # scan, so a change in a PR cannot reach these credentials before it is reviewed.
  subjects = [for s in var.allowed_subjects : "${local.sub_prefix}:${s}"]
}

resource "aws_iam_openid_connect_provider" "github" {
  count = var.create_oidc_provider ? 1 : 0

  url            = "https://${local.github_issuer}"
  client_id_list = ["sts.amazonaws.com"]

  tags = merge(var.tags, { Owner = var.owner })
}

# An account can hold only one provider per URL. Where another project already created
# it, look it up instead of creating a second one.
data "aws_iam_openid_connect_provider" "github" {
  count = var.create_oidc_provider ? 0 : 1
  url   = "https://${local.github_issuer}"
}

locals {
  oidc_provider_arn = var.create_oidc_provider ? aws_iam_openid_connect_provider.github[0].arn : data.aws_iam_openid_connect_provider.github[0].arn
}

resource "aws_iam_role" "scan" {
  name                 = var.role_name
  description          = "Read-only Prowler scan from GitHub Actions (${var.github_repo})"
  max_session_duration = 3600

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "GitHubActionsOidc"
      Effect    = "Allow"
      Principal = { Federated = local.oidc_provider_arn }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "${local.github_issuer}:aud" = "sts.amazonaws.com"
          "${local.github_issuer}:sub" = local.subjects
        }
      }
    }]
  })

  tags = merge(var.tags, { Owner = var.owner })
}

# The two AWS managed policies Prowler documents for a scan: configuration reads only.
resource "aws_iam_role_policy_attachment" "audit" {
  for_each = toset([
    "arn:aws:iam::aws:policy/SecurityAudit",
    "arn:aws:iam::aws:policy/job-function/ViewOnlyAccess",
  ])

  role       = aws_iam_role.scan.name
  policy_arn = each.value
}

# Belt and braces: a posture scan needs configuration, never data. Deny the data-plane
# reads explicitly, so a future change to either managed policy cannot widen them.
resource "aws_iam_role_policy" "no_data_reads" {
  name = "deny-data-reads"
  role = aws_iam_role.scan.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "NoSecretOrDataReads"
      Effect = "Deny"
      Action = [
        "s3:GetObject",
        "s3:GetObjectVersion",
        "secretsmanager:GetSecretValue",
        "ssm:GetParameter",
        "ssm:GetParameters",
        "ssm:GetParametersByPath",
        "kms:Decrypt",
        "dynamodb:GetItem",
        "dynamodb:BatchGetItem",
        "dynamodb:Query",
        "dynamodb:Scan",
        "lambda:GetFunction",
        "athena:GetQueryResults",
      ]
      Resource = "*"
    }]
  })
}
