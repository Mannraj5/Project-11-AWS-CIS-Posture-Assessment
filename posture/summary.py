"""Turn Prowler rows into a summary with no identifiers in it.

Scoring, per account:
- a requirement PASSES when every automated finding for it passed,
- it FAILS when any finding failed,
- it is MANUAL when Prowler has no automated check for it (an assessor decides).
Pass rate = passed / (passed + failed) automated requirements. Manual ones are reported
separately rather than counted as either, which is how CIS scores automated items.
"""

from __future__ import annotations

from collections import defaultdict

from .prowler_csv import Row

PASS, FAIL, MANUAL = "PASS", "FAIL", "MANUAL"


def section_key(requirement: str, section: str) -> str:
    """'2 Identity and Access Management' style labels, stable across scans. Prowler's
    Section attribute already starts with the number for CIS and the Essential Eight."""
    if section[:1].isdigit():
        return section.strip()
    return f"{requirement.split('.')[0]} {section}".strip()


def requirement_status(rows: list[Row]) -> dict[str, str]:
    statuses: dict[str, set[str]] = defaultdict(set)
    for row in rows:
        statuses[row.requirement].add(row.status)
    result = {}
    for req, seen in statuses.items():
        if FAIL in seen:
            result[req] = FAIL
        elif PASS in seen:
            result[req] = PASS
        else:
            result[req] = MANUAL
    return dict(sorted(result.items(), key=lambda kv: _req_sort(kv[0])))


def _req_sort(req: str) -> tuple:
    """Natural order for 1.10 after 1.9, and for IDs like E8-1.2."""
    import re

    return tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in re.split(r"[.\-\s]", req) if p)


def summarise_account(rows: list[Row]) -> dict:
    status = requirement_status(rows)
    section_of = {}
    for row in rows:
        section_of.setdefault(row.requirement, section_key(row.requirement, row.section))

    sections: dict[str, dict[str, int]] = defaultdict(lambda: {PASS: 0, FAIL: 0, MANUAL: 0})
    for req, st in status.items():
        sections[section_of[req]][st] += 1

    totals = {s: sum(v[s] for v in sections.values()) for s in (PASS, FAIL, MANUAL)}
    findings = {
        "pass": sum(1 for r in rows if r.status == PASS),
        "fail": sum(1 for r in rows if r.status == FAIL),
    }
    return {
        "pass_rate": pass_rate(totals[PASS], totals[FAIL]),
        "requirements": {k.lower(): v for k, v in totals.items()},
        "findings": findings,
        "sections": {
            name: {
                "pass": v[PASS],
                "fail": v[FAIL],
                "manual": v[MANUAL],
                "pass_rate": pass_rate(v[PASS], v[FAIL]),
            }
            for name, v in sorted(sections.items(), key=lambda kv: _req_sort(kv[0].split()[0]))
        },
        "status": status,
    }


def pass_rate(passed: int, failed: int) -> float | None:
    automated = passed + failed
    return round(100 * passed / automated, 1) if automated else None


def combine(accounts: dict[str, dict]) -> dict:
    """Organisation view: a requirement passes only if it passes in every account."""
    merged: dict[str, set[str]] = defaultdict(set)
    for summary in accounts.values():
        for req, st in summary["status"].items():
            merged[req].add(st)
    passed = sum(1 for s in merged.values() if s == {PASS} or (PASS in s and FAIL not in s))
    failed = sum(1 for s in merged.values() if FAIL in s)
    return {"pass_rate": pass_rate(passed, failed), "pass": passed, "fail": failed}
