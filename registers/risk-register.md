# Risk register

Generated from `registers/risk-register.yml` by `python -m posture register`. Edit the YAML, not this file.

Rating = likelihood x impact (Low 1, Medium 2, High 3): 1-2 Low, 3-4 Medium, 6-9 High.

| ID | Finding | CIS | Accounts | L | I | Rating | E8 | Decision | Owner | Due / review | Status |
|----|---------|-----|----------|---|---|--------|----|----------|-------|--------------|--------|
| R-01 | Management account root user used for day-to-day console work | 2.7 | mgmt | M | H | High | Restrict administrative privileges | fix | Cloud administrator | 2026-12-18 | done |
| R-02 | IAM password policy below CIS (length under 14, no reuse prevention) | 2.8, 2.9 | mgmt, dev, prod | L | M | Low | none | fix | Cloud administrator | 2026-12-20 | done |
| R-03 | IAM Access Analyzer not enabled, so resources shared outside the account go unnoticed | 2.18 | mgmt, dev, prod | M | M | Medium | none | fix | Cloud administrator | 2026-12-20 | done |
| R-04 | No account-level S3 Block Public Access; one bucket policy mistake could expose logs or state | 3.1.4 | mgmt, dev | M | H | High | none | fix | Cloud administrator | 2026-12-20 | done |
| R-05 | No IAM role for managing AWS Support incidents | 2.15 | mgmt, dev, prod | L | L | Low | none | fix | Cloud administrator | 2026-12-20 | done |
| R-06 | CloudTrail log bucket accepts requests over plain HTTP | 3.1.1 | mgmt | L | M | Low | none | fix | Cloud administrator | 2026-12-20 | done |
| R-07 | OrganizationAccountAccessRole in member accounts has AdministratorAccess | 2.14 | dev, prod | L | H | Medium | Restrict administrative privileges | accept | Cloud administrator | 2027-03-11 | open |
| R-08 | No CloudWatch metric filters or alarms for CIS monitoring events (root use, sign-in without MFA, IAM, CloudTrail, Organizations, network and KMS changes) | 5.1, 5.2, 5.3, 5.4, 5.5, 5.6, 5.7, 5.8, 5.9, 5.10, 5.11, 5.12, 5.13, 5.14, 5.15 | mgmt, dev, prod | M | M | Medium | Restrict administrative privileges | accept | Security operations | 2027-03-11 | open |
| R-09 | AWS Config and AWS Security Hub not enabled | 4.3, 5.16 | mgmt, dev, prod | M | M | Medium | none | accept | Cloud administrator | 2027-03-11 | open |
| R-10 | CloudTrail logs encrypted with S3 managed keys, not a customer managed KMS key | 4.5 | mgmt, dev, prod | L | M | Low | none | accept | Cloud administrator | 2027-03-11 | open |
| R-11 | No CloudTrail data events for S3 object reads and writes | 4.8, 4.9 | mgmt, dev | L | M | Low | none | accept | Cloud administrator | 2027-03-11 | open |
| R-12 | MFA Delete not enabled on S3 buckets | 3.1.2 | mgmt, dev | L | M | Low | Regular backups | accept | Cloud administrator | 2027-03-11 | open |
| R-13 | No server access logging on the CloudTrail bucket | 4.4 | mgmt | L | L | Low | none | accept | Cloud administrator | 2027-03-11 | open |
| R-14 | Amazon Bedrock model invocation logging disabled | 7.4.2 | mgmt, dev, prod | L | L | Low | none | not-applicable | Cloud administrator |  | open |
| R-15 | Temporary Admin permission set in the management account, kept for the incident response lab | 2.14 | mgmt | M | H | High | Restrict administrative privileges | schedule | Cloud administrator | 2027-01-12 | open |

## Reasons

- **R-07** (accept): Created by AWS Organizations as the recovery path from the management account into a member account if IAM Identity Center fails. Only principals in the management account can assume it, nobody uses it day to day, and CloudTrail plus the detection lab's guardrail rule record its use. Removing it would leave no way back in if SSO broke.
- **R-08** (accept): Compensating control: the detection-as-code project runs tested Sigma/ES|QL rules over this organisation's CloudTrail for root sign-in, console sign-in without MFA, CloudTrail tampering, IAM access key creation, guardrail (SCP and permission set) changes and activity outside Sydney. Caveat: that SIEM runs on demand, not 24/7, so alerts are not real time. Network, KMS and Config alarms have no equivalent rule; the lab has no VPC workloads or customer KMS keys.
- **R-09** (accept): Both bill per configuration item, rule evaluation or finding, which breaks the lab's US$0 budget. This assessment (Prowler, weekly in GitHub Actions) covers the same CIS checks for free. A production client should enable both, delegated to a security account.
- **R-10** (accept): Logs are already encrypted at rest (SSE-S3) and the bucket is private. A KMS key adds about US$1 a month plus key policy work for every log reader; the benefit (a separate decrypt permission) is small with a single administrator.
- **R-11** (accept): Data events are billed per event. The only buckets hold CloudTrail logs and Terraform state, with no client data, and bucket-level changes are already logged as management events.
- **R-12** (accept): MFA Delete can only be turned on by the root user with the CLI, which conflicts with R-01 (no root use). Compensating controls: CloudTrail log file validation is on (a deleted or changed log file shows up in the digest), and the SCP denies deleting or stopping the trail from member accounts (attached 2026-12-12; before then this control was missing, see the correction in docs/report.md). Versioning is on for the Terraform state bucket but off for the CloudTrail bucket; turning it on is a recommended follow-up in docs/report.md.
- **R-13** (accept): Needs a second log bucket. Bucket policy and configuration changes are already in CloudTrail, and the bucket is readable only by one permission set.
- **R-14** (not-applicable): Amazon Bedrock is not used in any account. To revisit if an AI workload is added.
