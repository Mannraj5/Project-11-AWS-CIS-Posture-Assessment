# Assessment plan

Written before the first scan, the way a consultant agrees scope with a client.

## Client and scope

| | |
|---|---|
| Client | Harbourline Advisory (lab organisation built in the identity lab) |
| Accounts | Management, `harbourline-dev`, `harbourline-prod` (AWS Organizations, no OUs) |
| Regions | `ap-southeast-2` (Sydney) plus global services (IAM, S3 account settings, Organizations). See "Regions" below |
| Benchmark | CIS AWS Foundations Benchmark v7.0 (newest in Prowler 5.54.0: 94 requirements, 44 automated in CIS terms), plus Prowler's ASD Essential Eight framework |
| Tool | Prowler (open source), pinned version, run from the assessor's PC and weekly from GitHub Actions |
| Access | Read only: AWS managed `SecurityAudit` + `ViewOnlyAccess`. Fixes are a separate, approved change with a temporary Admin session |
| Out of scope | Workloads and data, Microsoft Entra ID (assessed in the identity lab), anything not owned by the client |
| Cost limit | US$0. No AWS Config, Security Hub or GuardDuty: they bill per resource or per finding |

## Regions

The organisation has a Service Control Policy that denies every Region except Sydney in
the member accounts (global services excepted). A scan of other Regions in dev and prod
would only produce `AccessDenied` errors, so the scan covers Sydney and the global
services. Region-specific CIS items for the other Regions (for example EBS default
encryption, Access Analyzer) are recorded once in the register as **not applicable,
compensating control: region-deny SCP**, rather than as dozens of findings. The
management account is not bound by SCPs, so that gap is recorded as its own risk.

**Correction (13 December 2026).** The paragraph above is wrong about the time of the
scan. The region-deny SCP had been written in Project 8 but was **not attached**; the
organisation only had `FullAWSAccess` and a leave/close-account deny. Project 12 found this
on 12 December 2026 when an attack that the SCP should have blocked succeeded, and the SCP
has been attached since then. So other Regions in dev and prod were open during this
assessment, and limiting the scan to Sydney was a scope decision, not a technical limit.
Before attaching the SCP, Project 12 checked the dev and prod CloudTrail logs for calls
outside Sydney: the only ones were read-only calls from this assessment's Prowler scan and from Access Analyzer, so no
resources had been created in other Regions.

## Method

1. **Before scan.** Prowler, CIS framework, each account, read-only session. Raw output
   stays on the PC (`scans/raw/`, gitignored); only the redacted summary
   (`results/scans/<date>-before.json`) is committed.
2. **Triage.** Every failed requirement goes into `registers/risk-register.yml` with
   likelihood, impact, rating, owner and a decision: **fix**, **schedule**, **accept**
   (with a reason and a review date) or **not applicable** (with a reason). High risks
   cannot be accepted.
3. **Map.** Each entry is mapped to an ASD Essential Eight strategy (or `none`: most CIS
   items are cloud-platform controls that the Essential Eight does not cover) and to the
   ISM guideline that applies.
4. **Fix the quick wins** as code (`remediation/`, module `account-baseline`), reviewed in
   a pull request, applied with a temporary Admin session that is removed afterwards.
5. **After scan**, same settings. `python -m posture chart` draws before/after per section.
6. **Definition of done:** `python -m posture done results/scans/<after>.json --before
   results/scans/<before>.json` passes: the pass rate went up and every requirement still
   failing is accepted or scheduled.
7. **Weekly scan** in GitHub Actions with OIDC (no keys) so the chart becomes a trend.
8. **Report:** `docs/report.md`, one page for a manager, then the detail for an engineer.

## Scoring

A requirement **passes** in an account when every automated Prowler finding for it
passed, **fails** when any failed, and is **manual** when Prowler has no automated check.
Pass rate = passed / (passed + failed). Manual items are listed, not scored. The
organisation view counts a requirement as passing only if it passes in every account.

## Rules of handling

- Raw scan output holds account IDs, ARNs and resource names: it never leaves the PC or
  the CI runner. `python -m posture lint` fails the build if a 12-digit account ID,
  email, IP address or access key ID appears in any committed text file.
- In CI, the account ID is masked in the log before Prowler runs, and Prowler's own output
  goes to a file on the runner, not to the public log.
- Screenshots are redacted before they go into `evidence/`.
