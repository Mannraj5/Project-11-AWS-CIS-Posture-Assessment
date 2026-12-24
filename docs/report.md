# CIS AWS Foundations Benchmark assessment

| | |
|---|---|
| Client | Harbourline Advisory (lab organisation) |
| Assessor | Manraj Singh Makin |
| Date of assessment | 11 December 2026 |
| Benchmark | CIS Amazon Web Services Foundations Benchmark v7.0 |
| Tool | Prowler 5.54.0 (open source), read-only access |
| Scope | Management account, `harbourline-dev`, `harbourline-prod`; Sydney (`ap-southeast-2`) and global services |

> **Update, 24 December 2026.** The figures in this report are from 11 December. Since then
> the weekly scans of 14 and 21 December confirmed that the root user fix (R-01) holds, so
> R-01 is closed. The same scans raised one new risk, R-15: a temporary Admin permission set
> in the management account, needed for the incident response lab and due to be removed by
> 12 January 2027. The organisation pass rate is now 45.5%.

## Part 1: Summary for management

**Overall result.** The organisation met **29.5%** of the automated CIS checks before the
assessment and **43.2%** after the agreed fixes, with no extra running cost.

| Account | Before | After |
|---|---|---|
| Management | 31.8% | 45.5% |
| Development | 24.3% | 37.8% |
| Production | 25.0% | 39.4% |
| **Organisation** (a check passes only if it passes in every account) | **29.5%** | **43.2%** |

**What was found.** 33 CIS requirements failed in at least one account. They were grouped
into 14 risks and each one was given a decision:

| Decision | Risks | Examples |
|---|---|---|
| Fixed on the day | 5 | Public access block for S3 across each account, IAM Access Analyzer, password policy, AWS Support role, HTTPS-only CloudTrail log bucket |
| Fix in progress | 1 | Stop using the management account's root user (due 18 December) |
| Accepted with a reason | 7 | AWS Config and Security Hub (cost), CloudWatch alarms (covered by the detection lab), customer KMS key for logs |
| Not applicable | 1 | Amazon Bedrock logging (Bedrock is not used) |

**The three things that matter most:**

1. **The management account's root user was used for everyday work** (High). This is the
   most powerful identity in the organisation. From now on, administrators sign in
   through the IAM Identity Center portal with a permission set granted for the task.
2. **No account-wide block on public S3 access** (High, now fixed). One wrong bucket policy
   could have published the audit logs or the Terraform state.
3. **No real-time alerting in AWS itself** (Medium, accepted). CIS expects CloudWatch
   alarms for root use, sign-in without MFA and changes to IAM or CloudTrail. The
   organisation relies instead on detection rules in its separate SIEM, which is tested but
   not running around the clock. This is the biggest remaining gap for a real client.

**Cost.** US$0. AWS Config, Security Hub and GuardDuty were deliberately not used, because
they bill per resource or per finding. A weekly scan now runs automatically in GitHub
Actions, without stored keys, so the score is tracked over time.

**Recommended next steps (next 90 days):**

1. Close R-01: no root sign-in in the management account (the weekly scan confirms it).
2. Turn on versioning for the CloudTrail log bucket (low cost, protects the audit trail).
3. Review the Developer permission set: Prowler reports that its CloudFormation rights
   could be used to escalate privilege.
4. Archive the expected IAM Access Analyzer findings with a documented archive rule, so
   only new external access raises a finding.
5. Review every accepted risk on 11 March 2027, or earlier if a real workload or client
   data is added.

## Part 2: Detail for engineers

### Method

1. Read-only permission set `p11-SecurityAudit` (AWS managed `SecurityAudit` and
   `ViewOnlyAccess`) for one named administrator in all three accounts.
2. Prowler with `--compliance cis_7.0_aws asd_essential_eight_aws`, Sydney plus global
   services. Other Regions were out of scope (see the assessment plan). The plan assumed a
   Service Control Policy blocked them in the member accounts; it was not attached at the
   time (see the correction under Limitations).
3. Scoring: a requirement passes in an account when every automated finding for it passes,
   and fails if any finding fails. Pass rate = passed / (passed + failed). Manual items
   (26 to 27 per account, mostly the Machine Learning section) are listed, not scored.
4. Triage into `registers/risk-register.yml`: likelihood × impact, owner, decision, due or
   review date. High risks could not be accepted.
5. Fixes in Terraform (`modules/account-baseline`, 18 resources across 3 accounts),
   applied in one reviewed plan with a temporary Admin assignment, removed the same day.
   One manual change: the CloudTrail bucket policy, which belongs to an earlier project.
6. After scan with the same settings. `python -m posture done` checks that the pass rate
   went up and that every remaining failure has a decision in the register.

### Results by CIS section (after, all three accounts)

| Section | Management | Development | Production |
|---|---|---|---|
| 2 Identity and Access Management | 16 pass, 1 fail | 10 pass, 1 fail | 10 pass, 1 fail |
| 3 Storage | 2 pass, 1 fail | 2 pass, 1 fail | 1 pass, 0 fail |
| 4 Logging | 2 pass, 5 fail | 2 pass, 4 fail | 2 pass, 2 fail |
| 5 Monitoring | 0 pass, 16 fail | 0 pass, 16 fail | 0 pass, 16 fail |
| 7 Machine Learning | 0 pass, 1 fail | 0 pass, 1 fail | 0 pass, 1 fail |

Section 5 (15 CloudWatch alarm checks plus Security Hub) is two thirds of what remains.
Outside section 5 the organisation passes 19 of 28 scored requirements (68%).

### Findings and decisions

| ID | Finding | CIS | Rating | Decision | Status |
|---|---|---|---|---|---|
| R-01 | Management root user used for daily work | 2.7 | High | Fix (process) | Done, confirmed 14 Dec |
| R-02 | Password policy below CIS | 2.8, 2.9 | Low | Fix (Terraform) | Done |
| R-03 | IAM Access Analyzer off | 2.18 | Medium | Fix (Terraform) | Done |
| R-04 | No account-level S3 Block Public Access | 3.1.4 | High | Fix (Terraform) | Done |
| R-05 | No AWS Support role | 2.15 | Low | Fix (Terraform) | Done |
| R-06 | CloudTrail bucket allows HTTP | 3.1.1 | Low | Fix (console) | Done |
| R-07 | `OrganizationAccountAccessRole` has AdministratorAccess | 2.14 | Medium | Accept | Review 11 Mar 2027 |
| R-08 | No CloudWatch alarms for CIS events | 5.1 to 5.15 | Medium | Accept (detection lab) | Review 11 Mar 2027 |
| R-09 | AWS Config and Security Hub off | 4.3, 5.16 | Medium | Accept (cost) | Review 11 Mar 2027 |
| R-10 | CloudTrail not encrypted with a customer KMS key | 4.5 | Low | Accept | Review 11 Mar 2027 |
| R-11 | No S3 data events | 4.8, 4.9 | Low | Accept (cost) | Review 11 Mar 2027 |
| R-12 | No MFA Delete | 3.1.2 | Low | Accept | Review 11 Mar 2027 |
| R-13 | No access logging on the CloudTrail bucket | 4.4 | Low | Accept | Review 11 Mar 2027 |
| R-14 | Bedrock invocation logging off | 7.4.2 | Low | Not applicable | Bedrock not used |

The reason for every accepted risk is in [the register](../registers/risk-register.md).

**A failure caused by the assessment itself.** The first after scan showed a new failure,
CIS 2.14 in the management account. The temporary Admin permission set used to apply
the fixes had created a role with AdministratorAccess. The done check failed until the
assignment was removed; a re-scan of that account then passed. Short-lived admin access
still shows up in a posture scan, which is why it has to be removed straight after use.

### Essential Eight view

Prowler's ASD Essential Eight framework (November 2023, Maturity Level 1) scored 14.3%
for the organisation, unchanged by the fixes. Most Essential Eight strategies apply to
endpoints and Microsoft Office, so 24 of the 35 to 38 items reported per account are manual or not
applicable to an AWS-only environment. The automated failures that do apply:

| Strategy | What Prowler checks | Observation |
|---|---|---|
| Patch applications / operating systems | Amazon Inspector and AWS Config enabled | Not enabled (cost). No EC2 workloads today, so there is nothing to patch yet |
| Multi-factor authentication | Alarm on console sign-in without MFA | Same gap as R-08; MFA itself is required through Entra ID Security Defaults |
| Restrict administrative privileges | Access Analyzer with no active findings; no admin policies; no privilege escalation in inline policies | Access Analyzer findings are all expected role trusts (Identity Center, GitHub OIDC, support role, `OrganizationAccountAccessRole`): archive them. The Developer permission set's CloudFormation rights are flagged as a possible escalation path: review |
| Regular backups | Backup vaults, versioning and cross-Region replication | CloudTrail bucket has versioning off (recommendation 2). Cross-Region replication conflicts with the Sydney-only SCP and is not planned |

The register maps each CIS risk to the Essential Eight strategy and ISM guideline it
supports (`e8` and `ism` fields).

### Limitations

- **Correction (13 December 2026):** this report and the assessment plan described the
  region-deny SCP as a working control during the scan. It was not attached until
  12 December 2026, when Project 12's incident response lab found the gap. Two decisions
  relied on it: R-03 (Access Analyzer in Sydney only) and R-12 (MFA Delete, compensating
  control). Both hold now that the SCP is attached; between the scan and 12 December they
  relied on the other controls listed. Dev and prod CloudTrail showed no resources created
  outside Sydney in that time.

- One Region in scope. A resource created outside Sydney in the management account would
  not be scanned, because the SCP does not apply to the management account. Few people can
  act there: no standing admin, and no root use once R-01 is closed.
- Prowler checks configuration, not behaviour. The CloudWatch alarm decision relies on the
  detection lab being run, which this assessment did not test.
- The lab has no workloads (no EC2, RDS or VPC traffic), so many checks had no resources
  to test and do not appear in the totals.
- Raw scanner output stays on the assessor's PC; this repository holds only redacted
  summaries.
