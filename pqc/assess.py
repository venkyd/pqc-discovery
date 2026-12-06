"""Turns a run's findings into a scored backlog: triage, enrich, score, narrate.

The model stages run only when a runner is given. Each one that fails leaves a
note and the findings as they were; scoring always runs, in code.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
from typing import Optional

from pqc import commitments as commit
from pqc.accept import apply
from pqc.agents import Runner
from pqc.engagement import Engagement
from pqc.enrich import enrich
from pqc.finding import Finding
from pqc.narrative import narrate
from pqc.policy import Policy
from pqc.report import Narrative, backlog
from pqc.scoring import score_findings
from pqc.triage import triage

MODEL_OFF = "model mode is off: triage and enrichment were skipped and the report has no narrative"


@dataclass
class Assessment:
    findings: list[Finding]
    notes: list[str] = field(default_factory=list)
    narrative: Optional[Narrative] = None


def assess(findings: list[Finding], engagement: Engagement, policy: Policy,
           runner: Optional[Runner] = None, top: int = 10, *,
           accepted=(), commitments=(), today: Optional[date] = None,
           examined=frozenset()) -> Assessment:
    notes: list[str] = []
    if runner is None:
        notes.append(MODEL_OFF)
    else:
        findings, more = triage(findings, engagement, policy, runner)
        notes += more
        findings, more = enrich(findings, engagement, runner)
        notes += more
    scored = sorted(score_findings(findings, policy), key=lambda f: f.id)
    if accepted:
        scored, more = apply(scored, list(accepted), today or date.today(), set(examined))
        notes += more
    if commitments:
        scored, more = commit.apply(scored, list(commitments), today or date.today(),
                                    set(examined))
        notes += more
    narrative = None
    if runner is not None:
        narrative, more = narrate(backlog(scored)[:top], engagement, runner)
        notes += more
    return Assessment(findings=scored, notes=notes, narrative=narrative)
