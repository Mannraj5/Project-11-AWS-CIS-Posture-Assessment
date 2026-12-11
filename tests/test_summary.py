import json
from pathlib import Path

from posture.__main__ import main
from posture.prowler_csv import read_rows
from posture.summary import combine, pass_rate, summarise_account

FIXTURE = Path(__file__).parent / "fixtures" / "prowler_cis_7.0_aws.csv"


def test_reads_prowler_5_csv_layout():
    rows = read_rows(FIXTURE)
    assert len(rows) == 9
    assert {r.status for r in rows} == {"PASS", "FAIL", "MANUAL"}


def test_requirement_fails_if_any_finding_fails():
    s = summarise_account(read_rows(FIXTURE))
    assert s["status"]["3.1.4"] == "FAIL"  # one bucket passed, the account setting failed
    assert s["status"]["4.1"] == "PASS"
    assert s["status"]["2.20"] == "MANUAL"


def test_pass_rate_counts_automated_requirements_only():
    s = summarise_account(read_rows(FIXTURE))
    # 3 pass (2.1.1, 4.1, 4.2), 4 fail (2.11, 2.12, 3.1.4, 3.2.1), 1 manual
    assert s["requirements"] == {"pass": 3, "fail": 4, "manual": 1}
    assert s["pass_rate"] == 42.9


def test_sections_use_prowler_names_in_order():
    s = summarise_account(read_rows(FIXTURE))
    assert list(s["sections"]) == ["2 Identity and Access Management", "3 Storage", "4 Logging"]
    assert s["sections"]["4 Logging"]["pass_rate"] == 100.0


def test_natural_requirement_order():
    s = summarise_account(read_rows(FIXTURE))
    ids = list(s["status"])
    assert ids.index("2.1.1") < ids.index("2.11") < ids.index("2.20")


def test_pass_rate_with_nothing_automated():
    assert pass_rate(0, 0) is None


def test_organisation_needs_every_account_to_pass():
    a = {"status": {"1.1": "PASS", "1.2": "PASS"}}
    b = {"status": {"1.1": "PASS", "1.2": "FAIL"}}
    assert combine({"dev": a, "prod": b}) == {"pass_rate": 50.0, "pass": 1, "fail": 1}


def test_summary_file_has_no_identifiers(tmp_path, monkeypatch):
    import posture.__main__ as cli

    monkeypatch.setattr(cli, "RESULTS", tmp_path)
    assert main(["summarise", f"dev={FIXTURE}", "--label", "before", "--date", "2026-12-11"]) == 0
    text = (tmp_path / "scans" / "2026-12-11-before.json").read_text(encoding="utf-8")
    assert "111111111111" not in text and "bucket-a" not in text
    assert json.loads(text)["accounts"]["dev"]["pass_rate"] == 42.9


def test_merge_and_history(tmp_path, monkeypatch):
    import posture.__main__ as cli

    monkeypatch.setattr(cli, "RESULTS", tmp_path)
    main(["summarise", f"dev={FIXTURE}", "--label", "weekly-dev", "--date", "2026-12-14"])
    main(["summarise", f"prod={FIXTURE}", "--label", "weekly-prod", "--date", "2026-12-14"])
    scans = tmp_path / "scans"
    assert main(["merge", str(scans / "2026-12-14-weekly-dev.json"), str(scans / "2026-12-14-weekly-prod.json"), "--label", "weekly"]) == 0
    merged = json.loads((scans / "2026-12-14-weekly.json").read_text(encoding="utf-8"))
    assert set(merged["accounts"]) == {"dev", "prod"}
    assert main(["history", str(scans / "2026-12-14-weekly.json")]) == 0
    assert main(["history", str(scans / "2026-12-14-weekly.json")]) == 0  # no duplicate rows
    lines = (tmp_path / "history.csv").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1 + 3  # header + dev, prod, organisation


def test_charts_render(tmp_path, monkeypatch):
    import posture.__main__ as cli

    monkeypatch.setattr(cli, "RESULTS", tmp_path)
    main(["summarise", f"dev={FIXTURE}", "--label", "before", "--date", "2026-12-11"])
    main(["summarise", f"dev={FIXTURE}", "--label", "after", "--date", "2026-12-18"])
    scans = tmp_path / "scans"
    assert main(["chart", str(scans / "2026-12-11-before.json"), str(scans / "2026-12-18-after.json")]) == 0
    assert (tmp_path / "before-after.png").stat().st_size > 10_000
