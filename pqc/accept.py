"""Accepted findings: a person's decision, with a reason, that a finding needs
no action for now. The file sits beside the engagement file. An accepted
finding stays in every output; it only leaves the backlog."""

from __future__ import annotations

import re
from datetime import date
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from pqc.finding import Accepted, Finding

MAX_FILE_BYTES = 100_000
_NUMBERED = re.compile(r"^(.+#.+-)\d+$")


class AcceptError(Exception):
    pass


class Acceptance(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding: str = Field(pattern=r"^[a-z0-9]+:[0-9a-f]{12}$")
    reason: str = Field(min_length=10, max_length=300)
    by: str = Field(min_length=1, max_length=100)
    until: date | None = None

    @field_validator("reason", "by")
    @classmethod
    def _one_printable_line(cls, value: str) -> str:
        if not value.isprintable():
            raise ValueError("must be one line of printable text")
        return value


class _File(BaseModel):
    model_config = ConfigDict(extra="forbid")

    accepted: list[Acceptance] = Field(default_factory=list)


def read_side_file(path: Path, name: str) -> object | None:
    """Parsed YAML of a file kept beside the engagement file. None when the
    file is absent, empty, or holds its heading with no entries."""
    path = Path(path)
    if not path.is_file():
        return None
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            raise AcceptError(f"{name} at {path} is larger than {MAX_FILE_BYTES} bytes")
        data = yaml.safe_load(path.read_text())
    except (yaml.YAMLError, UnicodeDecodeError, OSError, RecursionError) as exc:
        raise AcceptError(f"{name} at {path} could not be read: {type(exc).__name__}") from None
    if isinstance(data, dict) and len(data) == 1 and next(iter(data.values())) is None:
        return None
    return data


def first_problem(exc: ValidationError) -> str:
    """The first validation problem, without the input: it can be huge, and it
    is outside text."""
    first = exc.errors(include_input=False, include_url=False)[0]
    where = ".".join(str(part) for part in first["loc"]) or "the file"
    return f"{where}: {first['msg']}".replace("\n", " ")[:400]


def load_accepted(path: Path) -> list[Acceptance]:
    data = read_side_file(path, "accepted.yaml")
    if data is None:
        return []
    try:
        entries = _File.model_validate(data).accepted
    except ValidationError as exc:
        raise AcceptError(f"accepted.yaml at {path} is invalid: {first_problem(exc)}") from None
    seen: set[str] = set()
    for entry in entries:
        if entry.finding in seen:
            raise AcceptError(f"accepted.yaml at {path} lists {entry.finding} twice")
        seen.add(entry.finding)
    return entries


def apply(
    findings: list[Finding], acceptances: list[Acceptance], today: date, examined: set[str]
) -> tuple[list[Finding], list[str]]:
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
            notes.append(
                f"the acceptance of {finding.id} ended on {entry.until.isoformat()}; "
                "it is back in the backlog"
            )
            out.append(finding)
            continue
        out.append(
            finding.model_copy(
                update={
                    "accepted": Accepted(
                        reason=entry.reason,
                        by=entry.by,
                        until=entry.until.isoformat() if entry.until else None,
                    )
                }
            )
        )
    # Code findings are numbered per file in line order, so a new call above an
    # accepted one takes its number, and with it the acceptance.
    for finding in out:
        match = _NUMBERED.match(finding.asset.location) if finding.accepted else None
        if match:
            alike = sum(1 for other in out if other.asset.location.startswith(match.group(1)))
            if alike > 1:
                where = finding.asset.location.split("#")[0]
                notes.append(
                    f"{finding.id} is accepted and {where} now holds {alike} findings of that "
                    "kind; they are numbered in line order, so check the acceptance still "
                    "covers the one it was written for"
                )
    for entry in acceptances:
        if entry.finding not in used and entry.finding.split(":")[0] in examined:
            notes.append(f"accepted.yaml names {entry.finding}, which this run did not find")
    return out, notes
