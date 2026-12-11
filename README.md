# AWS CIS Posture Assessment

[![ci](https://github.com/Mannraj5/Project-11-AWS-CIS-Posture-Assessment/actions/workflows/ci.yml/badge.svg)](https://github.com/Mannraj5/Project-11-AWS-CIS-Posture-Assessment/actions/workflows/ci.yml)

**Problem:** a small firm runs three AWS accounts and does not know how they measure
against the CIS AWS Foundations Benchmark, or which gaps are worth fixing.

**What I did:** scanned all three accounts with Prowler (read-only), triaged every failure
like a consultant (fix, schedule, accept with a reason, or not applicable), mapped them
to the ASD Essential Eight (Prowler's ASD framework plus my own judgement in the register) and the ISM, fixed the quick wins as Terraform, re-scanned,
and set up a weekly scan in GitHub Actions with OIDC so the result is a trend.

**Results (11 Dec 2026, CIS v7.0, Prowler 5.54.0):**

| | Before | After |
|---|---|---|
| Management account | 31.8% | **45.5%** |
| harbourline-dev | 24.3% | **37.8%** |
| harbourline-prod | 25.0% | **39.4%** |
| **Organisation** (passes only if every account passes) | **29.5%** | **43.2%** |

- 33 failing requirements triaged into 14 risks: 6 fixed, 7 accepted with a reason and a
  review date, 1 not applicable. `python -m posture done` checks that nothing failing is
  left without a decision.
- 18 account settings fixed as Terraform across 3 accounts in one reviewed apply; one
  bucket policy fixed by hand. Cost: US$0.
- The check caught my own change: the temporary Admin session put a role with
  AdministratorAccess in the management account (CIS 2.14), and the done check failed
  until that access was removed.

![Pass rate per CIS section, before and after](results/before-after.png)

**Client report:** [docs/report.md](docs/report.md): a one-page summary for a manager, then the detail for an engineer.

## How it works

```mermaid
flowchart LR
    P[Prowler CIS scan<br/>SecurityAudit + ViewOnly] -->|raw CSV, stays local| S[posture summarise<br/>no identifiers]
    S --> R[Risk register<br/>fix / schedule / accept / n.a.]
    R --> T[Terraform quick wins<br/>account-baseline module]
    T --> P2[Re-scan]
    P2 --> C[Before/after chart<br/>definition-of-done check]
    G[GitHub Actions weekly<br/>OIDC, main only] --> P
```

| Folder | What is in it |
|--------|---------------|
| `posture/` | Python CLI: summarise Prowler output, validate the register, chart, done check, identifier lint |
| `registers/` | Risk register (YAML source + generated Markdown) |
| `modules/account-baseline` | Account-level CIS quick wins (S3 Block Public Access, EBS default encryption, Access Analyzer, password policy) |
| `modules/github-oidc-scan-role` | Read-only scan role trusted only by this repo's main branch |
| `bootstrap/`, `remediation/` | Root configs that apply the two modules to the three accounts |
| `results/` | Redacted scan summaries, history and charts |
| `docs/` | Assessment plan, lab guide, client report |

## Run it

```powershell
python -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
python -m pytest -q
python -m posture lint
```

The scan itself needs read access to the accounts: see [docs/lab-guide.md](docs/lab-guide.md).

## Security decisions

- No long-lived keys: people use IAM Identity Center, the weekly job uses GitHub OIDC with
  a role that trusts this repo's `main` branch only (pull requests never get credentials).
- The scan role is `SecurityAudit` + `ViewOnlyAccess` with an explicit deny on data reads.
- Raw scan output (account IDs, ARNs, resource names) never leaves the PC or the runner;
  CI fails if a committed file contains an account ID, email, IP address or access key.
- Cost US$0: no AWS Config, Security Hub or GuardDuty.
