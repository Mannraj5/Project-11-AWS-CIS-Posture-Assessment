"""Risk register: load, validate, render, and check the definition of done.

Definition of done (roadmap): the pass rate went up, and every requirement still failing
in the latest scan is either accepted with a reason or scheduled with an owner and a date.
"""

from __future__ import annotations

import datetime as dt
import re
from pathlib import Path

import yaml

ACCOUNTS = ("mgmt", "dev", "prod")
LEVELS = {"Low": 1, "Medium": 2, "High": 3}
DECISIONS = ("fix", "schedule", "accept", "not-applicable")
STATUSES = ("open", "done")
E8_STRATEGIES = (
    "Application control",
    "Patch applications",
    "Configure Microsoft Office macro settings",  # Prowler: "Restrict Microsoft Office macros"
    "User application hardening",
    "Restrict administrative privileges",
    "Patch operating systems",
    "Multi-factor authentication",
    "Regular backups",
    "none",
)
ID_RE = re.compile(r"^R-\d{2}$")
CIS_RE = re.compile(r"^\d+(\.\d+)+$")


def rating(likelihood: str, impact: str) -> str:
    score = LEVELS[likelihood] * LEVELS[impact]
    return "High" if score >= 6 else "Medium" if score >= 3 else "Low"


def load(path: Path) -> list[dict]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return data.get("risks", [])


def _date(value) -> dt.date | None:
    if isinstance(value, dt.date):
        return value
    try:
        return dt.date.fromisoformat(str(value))
    except ValueError:
        return None


def validate(risks: list[dict]) -> list[str]:
    errors = []
    seen = set()
    for r in risks:
        rid = r.get("id", "?")
        where = f"{rid}:"
        if not ID_RE.match(str(rid)):
            errors.append(f"{where} id must look like R-01")
        if rid in seen:
            errors.append(f"{where} duplicate id")
        seen.add(rid)
        for field in ("finding", "cis", "accounts", "likelihood", "impact", "rating", "owner", "decision", "status", "e8"):
            if field not in r or r[field] in (None, "", []):
                errors.append(f"{where} missing {field}")
        if errors and errors[-1].startswith(where + " missing"):
            continue
        if not all(CIS_RE.match(str(c)) for c in r["cis"]):
            errors.append(f"{where} cis must be requirement IDs like 1.4")
        if not set(r["accounts"]) <= set(ACCOUNTS):
            errors.append(f"{where} accounts must be from {ACCOUNTS}")
        if r["likelihood"] not in LEVELS or r["impact"] not in LEVELS:
            errors.append(f"{where} likelihood/impact must be Low, Medium or High")
        elif r["rating"] != rating(r["likelihood"], r["impact"]):
            errors.append(f"{where} rating should be {rating(r['likelihood'], r['impact'])}")
        if r["decision"] not in DECISIONS:
            errors.append(f"{where} decision must be one of {DECISIONS}")
        if r["status"] not in STATUSES:
            errors.append(f"{where} status must be open or done")
        if r["e8"] not in E8_STRATEGIES:
            errors.append(f"{where} e8 must be an Essential Eight strategy or 'none'")
        if r["decision"] in ("fix", "schedule") and not _date(r.get("due")):
            errors.append(f"{where} {r['decision']} needs a due date")
        if r["decision"] in ("accept", "not-applicable") and len(str(r.get("reason", ""))) < 20:
            errors.append(f"{where} {r['decision']} needs a reason (20+ characters)")
        if r["decision"] == "accept" and not _date(r.get("review")):
            errors.append(f"{where} accept needs a review date")
        if r["decision"] == "accept" and r["rating"] == "High":
            errors.append(f"{where} a High risk cannot be accepted in this lab; fix or schedule it")
    return errors


def check_done(risks: list[dict], latest: dict, before: dict | None = None) -> list[str]:
    """Problems that stop the project being done. `latest`/`before` are scan summaries."""
    problems = []
    covered: dict[tuple[str, str], dict] = {}
    for r in risks:
        for acct in r["accounts"]:
            for req in r["cis"]:
                covered[(acct, str(req))] = r

    for acct, summary in latest["accounts"].items():
        for req, status in summary["status"].items():
            if status != "FAIL":
                continue
            r = covered.get((acct, req))
            if r is None:
                problems.append(f"{acct} {req}: failing and not in the register")
            elif r["decision"] == "fix" and r["status"] == "done":
                problems.append(f"{acct} {req}: {r['id']} marked fixed but still failing")

    if before is not None:
        b, a = before["organisation"]["pass_rate"], latest["organisation"]["pass_rate"]
        if b is not None and a is not None and a <= b:
            problems.append(f"pass rate did not improve ({b}% -> {a}%)")
    return problems


def render_markdown(risks: list[dict]) -> str:
    head = (
        "| ID | Finding | CIS | Accounts | L | I | Rating | E8 | Decision | Owner | Due / review | Status |\n"
        "|----|---------|-----|----------|---|---|--------|----|----------|-------|--------------|--------|\n"
    )
    lines = []
    for r in risks:
        when = r.get("due") or r.get("review") or ""
        lines.append(
            f"| {r['id']} | {r['finding']} | {', '.join(map(str, r['cis']))} | {', '.join(r['accounts'])} "
            f"| {r['likelihood'][0]} | {r['impact'][0]} | {r['rating']} | {r['e8']} | {r['decision']} "
            f"| {r['owner']} | {when} | {r['status']} |"
        )
    reasons = [f"- **{r['id']}** ({r['decision']}): {r['reason']}" for r in risks if r.get("reason")]
    out = "# Risk register\n\nGenerated from `registers/risk-register.yml` by `python -m posture register`. Edit the YAML, not this file.\n\n"
    out += "Rating = likelihood x impact (Low 1, Medium 2, High 3): 1-2 Low, 3-4 Medium, 6-9 High.\n\n"
    out += head + "\n".join(lines) + "\n"
    if reasons:
        out += "\n## Reasons\n\n" + "\n".join(reasons) + "\n"
    return out
