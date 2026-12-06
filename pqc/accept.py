"""Accepted findings: a person's decision, with a reason, that a finding needs
no action for now. The file sits beside the engagement file. An accepted
finding stays in every output; it only leaves the backlog."""
from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import Optional

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from pqc.finding import Accepted, Finding


class AcceptError(Exception):
    pass


class Acceptance(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding: str = Field(pattern=r"^[a-z0-9]+:[0-9a-f]{12}$")
    reason: str = Field(min_length=10, max_length=300)
    by: str = Field(min_length=1, max_length=100)
    until: Optional[date] = None

    @field_validator("reason", "by")
    @classmethod
    def _one_printable_line(cls, value: str) -> str:
        if not value.isprintable():
            raise ValueError("must be one line of printable text")
        return value


class _File(BaseModel):
    model_config = ConfigDict(extra="forbid")

    accepted: list[Acceptance] = Field(default_factory=list)


def load_accepted(path: Path) -> list[Acceptance]:
    path = Path(path)
    if not path.is_file():
        return []
    try:
        entries = _File.model_validate(yaml.safe_load(path.read_text())).accepted
    except (yaml.YAMLError, ValidationError, UnicodeDecodeError) as exc:
        raise AcceptError(f"accepted.yaml at {path} is invalid: {exc}") from None
    seen: set[str] = set()
    for entry in entries:
        if entry.finding in seen:
            raise AcceptError(f"accepted.yaml at {path} lists {entry.finding} twice")
        seen.add(entry.finding)
    return entries


def apply(findings: list[Finding], acceptances: list[Acceptance], today: date,
          examined: set[str]) -> tuple[list[Finding], list[str]]:
    """Mark the accepted findings. Returns the findings and notes for the report.

    A finding triage renamed is matched by its original id too. An acceptance
    past its `until` day is not applied. One that matches nothing is noted only
    when its collector ran, so a partial run stays quiet.
    """
    by_id = {entry.finding: entry for entry in acceptances}
    used: set[str] = set()
    notes: list[str] = []
    out: list[Finding] = []
    for finding in findings:
        entry = by_id.get(finding.id)
        if entry is None and finding.triage is not None:
            entry = by_id.get(finding.triage.original_id)
        if entry is None:
            out.append(finding)
            continue
        used.add(entry.finding)
        if entry.until is not None and entry.until < today:
            notes.append(f"the acceptance of {finding.id} ended on {entry.until.isoformat()}; "
                         "it is back in the backlog")
            out.append(finding)
            continue
        out.append(finding.model_copy(update={"accepted": Accepted(
            reason=entry.reason, by=entry.by,
            until=entry.until.isoformat() if entry.until else None)}))
    for entry in acceptances:
        if entry.finding not in used and entry.finding.split(":")[0] in examined:
            notes.append(f"accepted.yaml names {entry.finding}, which this run did not find")
    return out, notes
