# Lab guide

Do one step at a time. Commands are PowerShell on Windows, from the repo folder.
Tools: Python venv (`.venv`, Prowler pinned in `requirements-dev.txt`) and Terraform
(`D:\Tools\iac-bin`).

## 1. Read-only permission set (management account, IAM Identity Center)

Create permission set **p11-SecurityAudit**: AWS managed policies `SecurityAudit` and
`job-function/ViewOnlyAccess`, session duration 4 hours (a full scan of three accounts
takes a while). Assign it to `alex.admin` on all three accounts.

## 2. CLI profiles

Reuse the existing SSO session. One profile per account:

```powershell
aws configure sso --profile p11-audit-mgmt   # then p11-audit-dev, p11-audit-prod
aws sts get-caller-identity --profile p11-audit-dev
```

## 3. Before scan

```powershell
.\.venv\Scripts\Activate.ps1
foreach ($a in "mgmt","dev","prod") {
  prowler aws --profile "p11-audit-$a" --region ap-southeast-2 --compliance cis_7.0_aws asd_essential_eight_aws `
    --output-formats csv html --output-directory "scans/raw/before/$a" --no-banner --ignore-exit-code-3
}
# CSVs land in scans/raw/before/<account>/compliance/*_cis_7.0_aws.csv (and *_asd_essential_eight_aws.csv)
python -m posture summarise mgmt=<csv> dev=<csv> prod=<csv> --label before --prowler-version 5.54.0
python -m posture summarise mgmt=<e8csv> dev=<e8csv> prod=<e8csv> --label before-e8 --prowler-version 5.54.0
python -m posture history results/scans/<date>-before.json
```

The Essential Eight summary uses Prowler's own ASD Essential Eight mapping (Nov 2023, ML1); many of its items are endpoint controls that do not apply to an AWS account and show as manual.

## 4. Triage

Fill in `registers/risk-register.yml`, then `python -m posture register`.

## 5. Bootstrap the weekly scan (temporary Admin)

Assign the **Admin** permission set to `alex.admin` on all three accounts (management
console, IAM Identity Center). Profiles `p11-admin-mgmt`, `p11-admin-dev`,
`p11-admin-prod`. Copy `bootstrap/terraform.tfvars.example` to `terraform.tfvars`, fill
in the account IDs and the repo ID (`gh api repos/<owner>/<name> --jq .id`), then:

```powershell
terraform -chdir=bootstrap init
terraform -chdir=bootstrap plan "-out=bootstrap.tfplan"
terraform -chdir=bootstrap apply bootstrap.tfplan
```

Put the three role ARNs in GitHub secrets `AWS_SCAN_ROLE_MGMT`, `AWS_SCAN_ROLE_DEV`,
`AWS_SCAN_ROLE_PROD`.

## 6. Fix the quick wins

Same Admin session. Merge the remediation PR first, then:

```powershell
terraform -chdir=remediation init
terraform -chdir=remediation plan "-out=remediation.tfplan"
terraform -chdir=remediation apply remediation.tfplan
```

## 7. After scan

Repeat step 3 with `--label after` and `scans/raw/after/...`, then:

```powershell
python -m posture chart results/scans/<before>.json results/scans/<after>.json
python -m posture done results/scans/<after>.json --before results/scans/<before>.json
```

## 8. Clean up

- Remove the **Admin** assignments with *Change permission sets* (not *Remove access*,
  which drops every set for that account).
- Remove the `p11-SecurityAudit` assignments when the assessment is finished.
- At the very end of the weekly trend: `terraform -chdir=bootstrap destroy` and disable
  the weekly workflow. The remediation settings stay: they are free and they are the fix.
