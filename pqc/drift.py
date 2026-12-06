"""Compares a run's CBOM with the engagement's committed baseline, by finding id.

A finding is new when its id is not in the baseline. Triage renames a finding
(the id includes the algorithm), so a baseline entry is also known by the id it
had before triage: a run without the model then matches a baseline made with it.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from pqc.report import inert

FAILING_RISKS = ("hndl", "signature")
_NAMESPACE = uuid.UUID("6f1d2a9e-5c1b-4c7e-9a43-0d5f6f0b7c11")


class DriftError(Exception):
    pass


@dataclass(frozen=True)
class Entry:
    id: str
    collector: str
    location: str
    name: str
    risk: str
    original_id: str | None = None


@dataclass(frozen=True)
class Reclassified:
    """A finding the baseline already held, whose risk is different now."""

    entry: Entry  # as the run has it
    was: str  # the risk the baseline recorded

    @property
    def escalated(self) -> bool:
        return self.entry.risk in FAILING_RISKS and self.was not in FAILING_RISKS


@dataclass
class Drift:
    added: list[Entry] = field(default_factory=list)
    removed: list[Entry] = field(default_factory=list)
    not_compared: dict[str, str] = field(default_factory=dict)  # collector -> why
    warnings: list[str] = field(default_factory=list)  # what a collector could not scan
    reclassified: list[Reclassified] = field(default_factory=list)
    policy_change: str | None = None

    @property
    def blocking(self) -> list[Entry]:
        """New at a failing risk, or already known and moved into one."""
        new = [entry for entry in self.added if entry.risk in FAILING_RISKS]
        return new + [change.entry for change in self.reclassified if change.escalated]

    @property
    def other(self) -> list[Entry]:
        return [entry for entry in self.added if entry.risk not in FAILING_RISKS]

    @property
    def changed(self) -> bool:
        return bool(self.added or self.removed or self.reclassified)


def _entry(component: object, source: str) -> Entry:
    problem = DriftError(f"{source} has a component that was not written by pqc run")
    if not isinstance(component, dict) or not isinstance(component.get("properties"), list):
        raise problem
    properties = {
        p.get("name"): p.get("value") for p in component["properties"] if isinstance(p, dict)
    }
    ref = component.get("bom-ref")
    collector = properties.get("pqc:collector")
    risk = properties.get("pqc:quantum_risk")
    if not all(isinstance(value, str) and value for value in (ref, collector, risk)):
        raise problem
    evidence = component.get("evidence")
    occurrences = evidence.get("occurrences") if isinstance(evidence, dict) else None
    first = occurrences[0] if isinstance(occurrences, list) and occurrences else {}
    location = first.get("location", "") if isinstance(first, dict) else ""
    original = properties.get("pqc:original_id")
    return Entry(
        id=ref,
        collector=collector,
        location=str(location),
        name=str(component.get("name", "")),
        risk=risk,
        original_id=original if isinstance(original, str) and original else None,
    )


def entries(document: object, source: str = "the CBOM") -> list[Entry]:
    """One entry per component. Raises DriftError unless this is a CBOM from pqc run."""
    if (
        not isinstance(document, dict)
        or document.get("bomFormat") != "CycloneDX"
        or not isinstance(document.get("components"), list)
    ):
        raise DriftError(f"{source} is not a CycloneDX CBOM")
    return [_entry(component, source) for component in document["components"]]


def _read_json(path: Path) -> object:
    try:
        return json.loads(Path(path).read_text())
    except OSError as exc:
        raise DriftError(f"cannot read {path}: {exc.strerror or exc}") from None
    except ValueError:  # not JSON, or not text at all
        raise DriftError(f"{path} is not JSON") from None


def load_cbom(path: Path) -> dict:
    document = _read_json(path)
    entries(document, str(path))
    return document


def load_surfaces(path: Path) -> list[dict]:
    """The surfaces of the last run, from its run.json."""
    record = _read_json(path)
    surfaces = record.get("surfaces") if isinstance(record, dict) else None
    ok = isinstance(surfaces, list) and all(
        isinstance(s, dict)
        and isinstance(s.get("collector"), str)
        and isinstance(s.get("status"), str)
        for s in surfaces
    )
    if not ok:
        raise DriftError(f"{path} is not a run record")
    return surfaces


def _coverage(surfaces: list[dict]) -> tuple[set[str], set[str]]:
    """Collectors whose every surface was examined, and those with a failure."""
    seen = {s["collector"] for s in surfaces}
    failed = {s["collector"] for s in surfaces if s["status"] != "ok"}
    return seen - failed, failed


def _order(entry: Entry) -> tuple:
    return (entry.risk not in FAILING_RISKS, entry.location, entry.id)


def compare(baseline: dict, current: dict, surfaces: list[dict]) -> Drift:
    base, now = entries(baseline, "the baseline"), entries(current, "the run")
    complete, failed = _coverage(surfaces)
    known = {e.id for e in base} | {e.original_id for e in base if e.original_id}
    found = {e.id for e in now}
    added = [e for e in now if e.id not in known]
    removed = [
        e
        for e in base
        if e.collector in complete and e.id not in found and e.original_id not in found
    ]
    not_compared = {name: "a surface failed" for name in sorted(failed)}
    for name in sorted({e.collector for e in base} - complete - failed):
        not_compared[name] = "not run"
    warnings = [
        f"{s['collector']} {s.get('target', '')}: {note}"
        for s in surfaces
        for note in (s.get("notes") if isinstance(s.get("notes"), list) else [])
    ]
    # Same id, different risk. A finding triage renamed has a new id, so it is
    # already in `added`; it is not counted here as well.
    was = {e.id: e.risk for e in base}
    reclassified = []
    for entry in now:
        before = was.get(entry.id)
        if before is not None and before != entry.risk:
            reclassified.append(Reclassified(entry, before))
    reclassified.sort(key=lambda change: (not change.escalated, *_order(change.entry)[1:]))
    return Drift(
        sorted(added, key=_order),
        sorted(removed, key=_order),
        not_compared,
        warnings,
        reclassified,
        _policy_change(baseline, current),
    )


def _policy(document: dict) -> dict[str, str]:
    """The policy record pqc run stores in a CBOM's metadata, if it has one."""
    metadata = document.get("metadata")
    properties = metadata.get("properties") if isinstance(metadata, dict) else None
    found = {}
    for item in properties if isinstance(properties, list) else []:
        if isinstance(item, dict) and str(item.get("name", "")).startswith("pqc:policy_"):
            found[str(item["name"])[len("pqc:policy_") :]] = str(item.get("value", ""))
    return found


def _policy_change(baseline: dict, current: dict) -> str | None:
    before, after = _policy(baseline), _policy(current)
    if not before or not after or before == after:
        return None  # a baseline written before policies were recorded says nothing

    def name(record: dict[str, str]) -> str:
        return f"{record.get('profile', '?')} {record.get('version', '?')} ({record.get('digest', '?')})"

    return f"the policy changed since the baseline: {name(before)} -> {name(after)}"


def merge_baseline(
    baseline: dict | None, current: dict, surfaces: list[dict], prune: bool = False
) -> dict:
    """The baseline after accepting a run: everything it held, plus the run's
    findings. With `prune`, entries the run examined and did not find are dropped.

    An entry that triage resolved stands in for its untriaged form, so accepting
    a run made without the model does not undo it.
    """
    complete, failed = _coverage(surfaces)
    if failed:
        raise DriftError(
            f"the last run did not examine every surface ({', '.join(sorted(failed))}); "
            "a baseline is only accepted from a run with no failures"
        )
    found = {entry.id for entry in entries(current, "the run")}
    by_ref: dict[str, dict] = {}
    resolved: set[str] = set()
    if baseline is not None:
        base_entries = entries(baseline, "the baseline")  # validates before it is read
        for component, entry in zip(baseline["components"], base_entries, strict=True):
            gone = entry.id not in found and entry.original_id not in found
            if prune and gone and entry.collector in complete:
                continue
            by_ref[entry.id] = component
            if entry.original_id:
                resolved.add(entry.original_id)
    for component in current["components"]:
        if component["bom-ref"] not in resolved:
            by_ref[component["bom-ref"]] = component
    serial = uuid.uuid5(_NAMESPACE, "baseline:" + " ".join(sorted(by_ref)))
    return {
        "bomFormat": "CycloneDX",
        "specVersion": current.get("specVersion", "1.6"),
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": current.get("metadata", {}),
        "components": [by_ref[ref] for ref in sorted(by_ref)],
    }


def _plain(value: object) -> str:
    """One printable line, so nothing printed can forge another line of output."""
    return "".join(ch if ch.isprintable() else "?" for ch in str(value))


def _groups(drift: Drift) -> list[tuple[str, list[Entry]]]:
    return [
        ("new, at quantum risk", [e for e in drift.added if e.risk in FAILING_RISKS]),
        ("new, other", drift.other),
        ("no longer found", drift.removed),
    ]


def _reclassified_groups(drift: Drift) -> list[tuple[str, list[Reclassified]]]:
    return [
        ("risk changed, now at quantum risk", [c for c in drift.reclassified if c.escalated]),
        ("risk changed, other", [c for c in drift.reclassified if not c.escalated]),
    ]


def text_lines(drift: Drift) -> list[str]:
    lines = []
    for title, group in _groups(drift):
        if group:
            lines.append(f"{title} ({len(group)}):")
            lines += [
                f"  {_plain(e.risk):14} {_plain(e.name):16} {_plain(e.location)}  {_plain(e.id)}"
                for e in group
            ]
    for title, changes in _reclassified_groups(drift):
        if changes:
            lines.append(f"{title} ({len(changes)}):")
            lines += [
                f"  {_plain(c.was)} -> {_plain(c.entry.risk)}  {_plain(c.entry.name):16} "
                f"{_plain(c.entry.location)}  {_plain(c.entry.id)}"
                for c in changes
            ]
    if not drift.changed:
        lines.append("no differences from the baseline")
    if drift.policy_change:
        lines.append(_plain(drift.policy_change))
    lines += [f"not compared: {_plain(name)} ({why})" for name, why in drift.not_compared.items()]
    lines += [f"not fully examined: {_plain(warning)}" for warning in drift.warnings]
    return lines


def render(drift: Drift, name: str, command: str) -> str:
    """The comparison as markdown, for a job summary or an issue body. `command`
    is what accepts the differences."""
    count = len(drift.blocking)
    escalated = sum(1 for change in drift.reclassified if change.escalated)
    if count and escalated:
        result = (
            f"{count} finding{'s' if count != 1 else ''} at quantum risk that the baseline "
            f"did not hold at that risk ({escalated} already known, reclassified)."
        )
    elif count:
        result = f"{count} new finding{'s' if count != 1 else ''} at quantum risk."
    elif drift.changed:
        result = "No new findings at quantum risk. Other differences are listed below."
    else:
        result = "No differences from the baseline."
    lines = [f"## PQC drift: {inert(_plain(name))}", "", result]
    for title, group in _groups(drift):
        if not group:
            continue
        lines += [
            "",
            f"### {title[0].upper()}{title[1:]}",
            "",
            "| Risk | Cryptography | Location | Finding |",
            "| --- | --- | --- | --- |",
        ]
        lines += [
            f"| {inert(_plain(e.risk))} | {inert(_plain(e.name))} | "
            f"{inert(_plain(e.location))} | {inert(_plain(e.id))} |"
            for e in group
        ]
    for title, changes in _reclassified_groups(drift):
        if not changes:
            continue
        lines += [
            "",
            f"### {title[0].upper()}{title[1:]}",
            "",
            "| Was | Now | Cryptography | Location | Finding |",
            "| --- | --- | --- | --- | --- |",
        ]
        lines += [
            f"| {inert(_plain(c.was))} | {inert(_plain(c.entry.risk))} | "
            f"{inert(_plain(c.entry.name))} | {inert(_plain(c.entry.location))} | "
            f"{inert(_plain(c.entry.id))} |"
            for c in changes
        ]
    if drift.policy_change:
        lines += [
            "",
            f"{inert(_plain(drift.policy_change))[0].upper()}{inert(_plain(drift.policy_change))[1:]}.",
        ]
    if drift.not_compared:
        listed = ", ".join(f"{inert(_plain(n))} ({why})" for n, why in drift.not_compared.items())
        lines += ["", f"Not compared: {listed}."]
    if drift.warnings:
        lines += ["", "### Not fully examined", "", "The check says nothing about these:", ""]
        lines += [f"- {inert(_plain(warning))}" for warning in drift.warnings]
    if drift.changed:
        lines += [
            "",
            "To accept these differences, run the command below and commit the baseline, "
            "so the change is visible in review:",
            "",
            f"    {command}",
        ]
    return "\n".join(lines) + "\n"
