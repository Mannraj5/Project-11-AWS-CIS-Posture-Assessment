"""Read a Prowler compliance CSV (one row per requirement x check x resource).

Prowler writes `output/compliance/<name>_<framework>.csv`, semicolon separated, with
upper-case column names. Only the columns used here are required, and they are looked
up by name, so a new Prowler column does not break the reader.
"""

from __future__ import annotations

import csv
from dataclasses import dataclass
from pathlib import Path

REQUIRED = ("REQUIREMENTS_ID", "REQUIREMENTS_ATTRIBUTES_SECTION", "STATUS")


@dataclass(frozen=True)
class Row:
    requirement: str
    section: str
    status: str  # PASS, FAIL, MANUAL
    check_id: str
    account_id: str
    region: str
    muted: bool


def _sniff_delimiter(first_line: str) -> str:
    return ";" if first_line.count(";") >= first_line.count(",") else ","


def read_rows(path: Path) -> list[Row]:
    text = path.read_text(encoding="utf-8-sig")
    if not text.strip():
        return []
    delimiter = _sniff_delimiter(text.splitlines()[0])
    reader = csv.DictReader(text.splitlines(), delimiter=delimiter)
    fields = {f.upper(): f for f in (reader.fieldnames or [])}
    missing = [c for c in REQUIRED if c not in fields]
    if missing:
        raise ValueError(f"{path.name}: not a Prowler compliance CSV, missing {missing}")

    def get(record: dict, name: str) -> str:
        key = fields.get(name)
        return (record.get(key) or "").strip() if key else ""

    rows = []
    for record in reader:
        status = get(record, "STATUS").upper()
        if not status:
            continue
        rows.append(
            Row(
                requirement=get(record, "REQUIREMENTS_ID"),
                section=get(record, "REQUIREMENTS_ATTRIBUTES_SECTION"),
                status=status,
                check_id=get(record, "CHECKID"),
                account_id=get(record, "ACCOUNTID"),
                region=get(record, "REGION"),
                muted=get(record, "MUTED").lower() == "true",
            )
        )
    return rows
