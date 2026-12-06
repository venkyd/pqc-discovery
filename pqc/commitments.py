"""Commitments: for a finding, who will change it, by which remediation
pattern, and by when. The file sits beside the engagement file. A committed
finding stays in the backlog; the report says who owns it and what is late."""

from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from pqc.accept import AcceptError, first_problem, read_side_file
from pqc.finding import Committed, Finding
from pqc.report import backlog

# The remediation patterns in blueprint/remediation-patterns.md.
PATHS = (
    "tls-key-exchange",
    "certificate",
    "code-key-generation",
    "code-signing",
    "library-upgrade",
    "directory-trust",
    "vendor-controlled",
    "needs-triage",
)


class Commitment(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding: str = Field(pattern=r"^[a-z0-9]+:[0-9a-f]{12}$")
    owner: str = Field(min_length=1, max_length=100)
    path: Literal[PATHS]
    by: date

    @field_validator("owner")
    @classmethod
    def _one_printable_line(cls, value: str) -> str:
        if not value.isprintable():
            raise ValueError("must be one line of printable text")
        return value


class _File(BaseModel):
    model_config = ConfigDict(extra="forbid")

    commitments: list[Commitment] = Field(default_factory=list)


def load_commitments(path: Path) -> list[Commitment]:
    data = read_side_file(path, "commitments.yaml")
    if data is None:
        return []
    try:
        entries = _File.model_validate(data).commitments
    except ValidationError as exc:
        raise AcceptError(f"commitments.yaml at {path} is invalid: {first_problem(exc)}") from None
    seen: set[str] = set()
    for entry in entries:
        if entry.finding in seen:
            raise AcceptError(f"commitments.yaml at {path} lists {entry.finding} twice")
        seen.add(entry.finding)
    return entries


def apply(
    findings: list[Finding], commitments: list[Commitment], today: date, examined: set[str]
) -> tuple[list[Finding], list[str]]:
    """Mark the committed findings. Returns the findings and notes for the report.

    A finding triage renamed is matched by its original id too. Only a finding
    in the backlog is marked; a commitment on any other is noted. A commitment is
    overdue from the day after its date. One that matches nothing is noted only
    when its collector ran: it may simply have been fixed.
    """
    by_id = {entry.finding: entry for entry in commitments}
    open_ids = {f.id for f in backlog(findings)}
    used: set[str] = set()
    late: list[str] = []
    outside: list[str] = []
    out: list[Finding] = []
    for finding in findings:
        entry = by_id.get(finding.id)
        if entry is None and finding.triage is not None:
            entry = by_id.get(finding.triage.original_id)
        if entry is None:
            out.append(finding)
            continue
        used.add(entry.finding)
        if finding.id not in open_ids:
            # Accepted, dismissed or scored zero: there is nothing left to commit to.
            outside.append(finding.id)
            out.append(finding)
            continue
        overdue = entry.by < today
        if overdue:
            late.append(finding.id)
        out.append(
            finding.model_copy(
                update={
                    "commitment": Committed(
                        owner=entry.owner, path=entry.path, by=entry.by.isoformat(), overdue=overdue
                    )
                }
            )
        )
    notes: list[str] = []
    if late:
        noun = "commitment is" if len(late) == 1 else "commitments are"
        notes.append(
            f"{len(late)} {noun} past {'its' if len(late) == 1 else 'their'} date: "
            + ", ".join(late)
        )
    notes += [
        f"commitments.yaml names {found}, which is not in the backlog (accepted, "
        "dismissed or needing no action); remove the entry"
        for found in outside
    ]
    for entry in commitments:
        if entry.finding not in used and entry.finding.split(":")[0] in examined:
            notes.append(
                f"commitments.yaml names {entry.finding}, which this run did not "
                "find; if it was fixed, remove the entry"
            )
    return out, notes
