import copy
from pathlib import Path

import pytest

from posture import register as reg

GOOD = {
    "id": "R-01",
    "finding": "No account-level S3 Block Public Access",
    "cis": ["2.1.4"],
    "accounts": ["dev"],
    "likelihood": "Medium",
    "impact": "High",
    "rating": "High",
    "owner": "Cloud admin",
    "decision": "fix",
    "due": "2026-12-20",
    "status": "open",
    "e8": "none",
}


def scan(statuses: dict, rate: float) -> dict:
    return {"organisation": {"pass_rate": rate}, "accounts": {acct: {"status": s} for acct, s in statuses.items()}}


def test_rating_matrix():
    assert reg.rating("Low", "Low") == "Low"
    assert reg.rating("Low", "Medium") == "Low"
    assert reg.rating("Medium", "Medium") == "Medium"
    assert reg.rating("Low", "High") == "Medium"
    assert reg.rating("Medium", "High") == "High"


def test_good_entry_is_valid():
    assert reg.validate([GOOD]) == []


@pytest.mark.parametrize(
    "change, message",
    [
        ({"rating": "Low"}, "rating should be High"),
        ({"decision": "maybe"}, "decision must be"),
        ({"due": None}, "needs a due date"),
        ({"accounts": ["staging"]}, "accounts must be"),
        ({"cis": ["one"]}, "cis must be"),
        ({"e8": "Firewalls"}, "e8 must be"),
    ],
)
def test_bad_entries_are_caught(change, message):
    entry = {**copy.deepcopy(GOOD), **change}
    assert any(message in e for e in reg.validate([entry]))


def test_accept_needs_reason_and_review_date():
    entry = {**GOOD, "decision": "accept", "likelihood": "Low", "impact": "Medium", "rating": "Low"}
    errors = reg.validate([entry])
    assert any("needs a reason" in e for e in errors)
    assert any("review date" in e for e in errors)


def test_high_risk_cannot_be_accepted():
    entry = {**GOOD, "decision": "accept", "reason": "Costs more than the risk in this lab.", "review": "2027-03-01"}
    assert any("cannot be accepted" in e for e in reg.validate([entry]))


def test_duplicate_ids_rejected():
    assert any("duplicate" in e for e in reg.validate([GOOD, GOOD]))


def test_done_when_every_failure_is_covered():
    latest = scan({"dev": {"2.1.4": "FAIL", "1.1": "PASS"}}, 80.0)
    assert reg.check_done([GOOD], latest, scan({"dev": {}}, 50.0)) == []


def test_uncovered_failure_blocks_done():
    latest = scan({"prod": {"2.1.4": "FAIL"}}, 80.0)
    assert reg.check_done([GOOD], latest) == ["prod 2.1.4: failing and not in the register"]


def test_fix_marked_done_but_still_failing():
    latest = scan({"dev": {"2.1.4": "FAIL"}}, 80.0)
    problems = reg.check_done([{**GOOD, "status": "done"}], latest)
    assert problems == ["dev 2.1.4: R-01 marked fixed but still failing"]


def test_pass_rate_must_improve():
    latest = scan({"dev": {}}, 60.0)
    assert reg.check_done([GOOD], latest, scan({"dev": {}}, 60.0)) == ["pass rate did not improve (60.0% -> 60.0%)"]


def test_repo_register_is_valid():
    path = Path(__file__).resolve().parent.parent / "registers" / "risk-register.yml"
    assert reg.validate(reg.load(path)) == []
