"""Narrative for the report: model-written prose, checked by code.

The model sees only ranked metadata, never files. What it writes is accepted
only if every summary paragraph cites a finding that is in the run and nothing
it writes can render as a link, markup or a table. Otherwise the report ships
without narrative and says so.
"""
from __future__ import annotations

import json
import re
from typing import Optional

from pqc.agents import AgentCall, AgentError, Runner
from pqc.engagement import Engagement
from pqc.finding import Finding
from pqc.report import Narrative

CITATION = re.compile(r"\[([a-z0-9][a-z0-9_-]*:[0-9a-f]{12})\]")
MAX_PARAGRAPHS = 4
MAX_PARAGRAPH_CHARS = 700
MAX_ITEM_CHARS = 400
_FORBIDDEN = ("http://", "https://", "www.", "](", "<", ">", "`", "|")
_LEADING = ("#", ">", "-", "*", "+", "=")

SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["summary", "items"],
    "properties": {
        "summary": {"type": "array", "items": {"type": "string"}},
        "items": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["id", "text"],
                "properties": {"id": {"type": "string"}, "text": {"type": "string"}},
            },
        },
    },
}


class NarrativeError(Exception):
    pass


def _check(text: object, limit: int, what: str, allowed_ids: set) -> list[str]:
    if not isinstance(text, str) or not text.strip():
        raise NarrativeError(f"{what} is empty")
    if "\n" in text or "\r" in text:
        raise NarrativeError(f"{what} is more than one line")
    if len(text) > limit:
        raise NarrativeError(f"{what} is too long")
    lowered = text.lower()
    if any(bad in lowered for bad in _FORBIDDEN) or text.lstrip().startswith(_LEADING):
        raise NarrativeError(f"{what} contains a link or markup")
    cited = CITATION.findall(text)
    unknown = sorted(set(cited) - allowed_ids)
    if unknown:
        raise NarrativeError(f"{what} cites a finding that is not in this run: {unknown[0]}")
    return cited


def validate_narrative(output: object, allowed_ids: set) -> Narrative:
    if not isinstance(output, dict) or set(output) != {"summary", "items"}:
        raise NarrativeError("the narrative is not in the expected shape")
    summary, items = output["summary"], output["items"]
    if not isinstance(summary, list) or not isinstance(items, list):
        raise NarrativeError("the narrative is not in the expected shape")
    if not 1 <= len(summary) <= MAX_PARAGRAPHS:
        raise NarrativeError(f"the summary must have 1 to {MAX_PARAGRAPHS} paragraphs")
    for number, paragraph in enumerate(summary, 1):
        what = f"summary paragraph {number}"
        if not _check(paragraph, MAX_PARAGRAPH_CHARS, what, allowed_ids):
            raise NarrativeError(f"{what} cites no finding")
    notes: dict[str, str] = {}
    for item in items:
        if not isinstance(item, dict) or set(item) != {"id", "text"}:
            raise NarrativeError("an item is not in the expected shape")
        identifier = item["id"]
        if not isinstance(identifier, str) or identifier not in allowed_ids:
            raise NarrativeError(
                f"an item is about a finding that is not in this run: {str(identifier)[:40]}"
            )
        if identifier in notes:
            raise NarrativeError(f"{identifier} has a note twice")
        _check(item["text"], MAX_ITEM_CHARS, f"the note on {identifier}", allowed_ids)
        notes[identifier] = item["text"].strip()
    return Narrative(summary=[p.strip() for p in summary], items=notes)


def _facts(position: int, f: Finding) -> dict:
    return {
        "rank": position,
        "id": f.id,
        "score": f.score,
        "effort": f.score_detail.effort,
        "assumed": f.score_detail.assumed,
        "quantum_risk": f.crypto.quantum_risk,
        "function": f.crypto.function,
        "algorithm": f.crypto.algorithm,
        "key_size": f.crypto.key_size,
        "asset_type": f.asset.type,
        "location": f.asset.location,
        "exposure": f.enrichment.exposure,
        "owner": f.enrichment.owner,
        "data_class": f.enrichment.data_class,
        "shelf_life_years": f.enrichment.shelf_life_years,
        "certificate_not_after": f.certificate.not_after if f.certificate else None,
    }


def narrate(
    top: list[Finding], engagement: Engagement, runner: Runner
) -> tuple[Optional[Narrative], list[str]]:
    if not top:
        return None, []
    prompt = (
        f"Engagement {engagement.name}: tier {engagement.tier}, policy profile "
        f"{engagement.policy_profile}.\n"
        "The ranked backlog, highest priority first, as JSON:\n"
        + json.dumps([_facts(n, f) for n, f in enumerate(top, 1)], indent=1)
    )
    call = AgentCall(skill="pqc-report", prompt=prompt, schema=SCHEMA, roots=(), label="report")
    try:
        return validate_narrative(runner(call), {f.id for f in top}), []
    except (AgentError, NarrativeError) as exc:
        return None, [f"the report has no narrative: {exc}"]
