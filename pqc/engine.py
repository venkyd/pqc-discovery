"""Run collectors for an engagement and turn their drafts into validated findings."""

from __future__ import annotations

import json
import logging
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from pydantic import ValidationError

from pqc.collectors.base import UnknownCollector, get
from pqc.engagement import Engagement
from pqc.finding import Finding, stable_id
from pqc.policy import Policy

log = logging.getLogger("pqc")


@dataclass
class SurfaceResult:
    collector: str
    target: str
    status: str
    findings: int = 0
    dropped: int = 0
    error: str | None = None
    notes: list[str] = field(default_factory=list)


@dataclass
class RunResult:
    run_id: str
    findings: list[Finding] = field(default_factory=list)
    surfaces: list[SurfaceResult] = field(default_factory=list)
    policy: dict = field(default_factory=dict)  # profile, version, digest

    @property
    def ok(self) -> bool:
        return all(s.status == "ok" for s in self.surfaces)


class _Notes(logging.Handler):
    """Collects warnings a collector logs while examining one target."""

    def __init__(self) -> None:
        super().__init__(logging.WARNING)
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(record.getMessage())


def _stamp(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


# Source lines that mark a value a collector guessed rather than observed.
_GUESSED = {"changeability": "changeability: a configuration file"}


def finalize(draft: dict, collector: str, run_meta: dict, policy: Policy) -> Finding:
    crypto = dict(draft["crypto"])
    library = draft.get("library")
    if library:
        risk, rule = policy.classify_library(library["name"], library["version"])
    else:
        risk, rule = policy.classify(
            crypto["algorithm"], crypto["function"], crypto.get("key_size")
        )
    crypto["quantum_risk"] = risk
    crypto["policy_rule"] = rule
    record = dict(draft)
    record.update(
        crypto=crypto,
        collector=collector,
        run=run_meta,
        id=stable_id(
            collector,
            draft["asset"]["location"],
            crypto["function"],
            crypto["algorithm"],
            crypto.get("key_size"),
        ),
    )
    return Finding.model_validate(record)


def run(
    engagement: Engagement,
    policy: Policy,
    only: list[str] | None = None,
    now: datetime | None = None,
) -> RunResult:
    for name in only or []:
        if name not in engagement.collectors:
            listed = ", ".join(engagement.collectors)
            raise UnknownCollector(
                f"--only {name!r} is not one of this engagement's collectors ({listed})"
            )
    now = now or datetime.now(UTC)
    run_meta = {"id": f"{_stamp(now)}-{engagement.name}", "collected_at": _stamp(now)}
    result = RunResult(run_id=run_meta["id"], policy=policy.record())
    seen: set[str] = set()

    for name in engagement.collectors:
        if only and name not in only:
            continue
        collector = get(name)
        targets = engagement.targets(collector.scope_kind)
        if not targets:
            result.surfaces.append(
                SurfaceResult(name, "-", "failed", error="no targets in scope for this collector")
            )
            continue
        for target in targets:
            surface = SurfaceResult(name, str(target), "ok")
            result.surfaces.append(surface)
            notes = _Notes()
            collector_log = logging.getLogger("pqc.collector")
            collector_log.addHandler(notes)
            drafts: list[dict] = []
            try:
                engagement.require_in_scope(collector.scope_kind, target)
                # Consumed one at a time so that what was gathered before a
                # failure is kept; the surface is still reported as failed.
                for draft in collector.collect([target], engagement):
                    drafts.append(draft)
            except Exception as exc:  # one target failing must not stop the run
                surface.status = "failed"
                surface.error = f"{type(exc).__name__}: {exc}"
                log.error("%s failed on %s: %s", name, target, surface.error)
            finally:
                collector_log.removeHandler(notes)
                surface.notes = notes.messages
            for draft in drafts:
                try:
                    finding = finalize(draft, name, run_meta, policy)
                except (ValidationError, KeyError, TypeError, ValueError) as exc:
                    surface.dropped += 1
                    log.error("%s emitted an invalid record for %s: %s", name, target, exc)
                    continue
                if finding.id in seen:
                    surface.dropped += 1
                    log.error("%s emitted duplicate id %s", name, finding.id)
                    continue
                seen.add(finding.id)
                declared = engagement.declared_exposure(finding.asset.location)
                if declared and finding.enrichment.exposure == "unknown":
                    finding.enrichment.exposure = declared
                    finding.enrichment.sources.append("engagement.yaml exposure")
                for fact, value in engagement.declared_facts(finding.asset.location).items():
                    guess = _GUESSED.get(fact)
                    if guess in finding.enrichment.sources:
                        # A collector's guess from the kind of file; what the
                        # client states is the better information.
                        finding.enrichment.sources.remove(guess)
                        setattr(finding.enrichment, fact, "unknown")
                    if getattr(finding.enrichment, fact) == "unknown":
                        setattr(finding.enrichment, fact, value)
                        finding.enrichment.sources.append(f"engagement.yaml assets: {fact}")
                result.findings.append(finding)
                surface.findings += 1

    result.findings.sort(key=lambda f: f.id)
    return result


def write_outputs(result: RunResult, out_dir: Path) -> None:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "findings.json").write_text(
        json.dumps([f.model_dump(mode="json") for f in result.findings], indent=2) + "\n"
    )
    (out_dir / "run.json").write_text(
        json.dumps(
            {
                "run_id": result.run_id,
                "ok": result.ok,
                "policy": result.policy,
                "surfaces": [asdict(s) for s in result.surfaces],
            },
            indent=2,
        )
        + "\n"
    )
