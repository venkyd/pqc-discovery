"""Triage: resolve low-confidence code hits by reading the code around them.

The skill returns, per hit, a verdict and (for a true positive) the algorithm,
function and key size. It returns no free text. Code checks the result covers
exactly the hits asked about and names only algorithms the policy knows, then
re-runs classification. Anything else is rejected and the findings stay as
they were.
"""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from pqc.agents import AgentCall, AgentError, Runner, repo_name
from pqc.engagement import Engagement
from pqc.finding import Finding, Triage, stable_id
from pqc.policy import Policy

VERDICTS = ("true_positive", "false_positive", "undetermined")
FUNCTIONS = ("key_generation", "key_exchange", "encryption", "signature", "unknown")
_EVIDENCE = re.compile(r"^[^:]+:(\d+): (.*)$", re.S)


class _Result(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    verdict: Literal["true_positive", "false_positive", "undetermined"]
    algorithm: str
    function: Literal["key_generation", "key_exchange", "encryption", "signature", "unknown"]
    key_size: int | None = Field(default=None, gt=0, le=65536)


class _Output(BaseModel):
    model_config = ConfigDict(extra="forbid")

    results: list[_Result]


def schema(policy: Policy) -> dict:
    return {
        "type": "object",
        "additionalProperties": False,
        "required": ["results"],
        "properties": {
            "results": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["id", "verdict", "algorithm", "function", "key_size"],
                    "properties": {
                        "id": {"type": "string"},
                        "verdict": {"enum": list(VERDICTS)},
                        "algorithm": {"enum": policy.known_algorithms() + ["unknown"]},
                        "function": {"enum": list(FUNCTIONS)},
                        "key_size": {"type": ["integer", "null"]},
                    },
                },
            }
        },
    }


def build_prompt(repo: str, hits: list[Finding]) -> str:
    lines = [
        f"Repository: {repo}. Your working directory is its root.",
        "Triage each hit below and return one result per hit, using its id.",
        "",
        "Hits:",
    ]
    for hit in hits:
        relative = hit.asset.location.split("/", 2)[2].rsplit("#", 1)[0]
        match = _EVIDENCE.match(hit.evidence)
        lines.append(f"- id: {hit.id}")
        lines.append(f"  file: {relative}")
        if match:
            lines.append(f"  line: {match.group(1)}")
            lines.append(f"  scanner note: {match.group(2)}")
    return "\n".join(lines) + "\n"


def _resolve(finding: Finding, result: _Result, mark: Triage, policy: Policy) -> Finding:
    record = finding.model_dump(mode="json")
    risk, rule = policy.classify(result.algorithm, result.function, result.key_size)
    record["crypto"].update(
        algorithm=result.algorithm,
        function=result.function,
        key_size=result.key_size,
        quantum_risk=risk,
        policy_rule=rule,
    )
    size = f" {result.key_size}" if result.key_size else ""
    record.update(
        id=stable_id(
            finding.collector,
            finding.asset.location,
            result.function,
            result.algorithm,
            result.key_size,
        ),
        confidence="medium",
        evidence=f"{finding.evidence} (triage resolved this to {result.algorithm}{size}, "
        f"{result.function})",
        triage=mark.model_dump(),
        score=None,
        score_detail=None,
    )
    return Finding.model_validate(record)


def apply(findings: list[Finding], output: dict, asked_ids: set, policy: Policy) -> list[Finding]:
    """Findings with a valid triage result applied. Raises AgentError, changing
    nothing, if the result is not exactly about the hits that were asked."""
    try:
        parsed = _Output.model_validate(output)
    except ValidationError as exc:
        first = exc.errors()[0]
        where = ".".join(str(part) for part in first["loc"])
        raise AgentError(f"the triage result is not valid ({where}: {first['msg']})") from None
    if sorted(r.id for r in parsed.results) != sorted(asked_ids):
        raise AgentError("the triage result does not cover exactly the hits it was asked about")
    known = set(policy.known_algorithms())
    for result in parsed.results:
        if result.algorithm != "unknown" and result.algorithm not in known:
            raise AgentError("triage named an algorithm the policy does not know")

    by_id = {result.id: result for result in parsed.results}
    taken = {finding.id for finding in findings}
    out = []
    for finding in findings:
        result = by_id.get(finding.id)
        if result is None:
            out.append(finding)
            continue
        verdict = result.verdict
        if verdict == "true_positive" and "unknown" in (result.algorithm, result.function):
            verdict = "undetermined"
        mark = Triage(
            verdict=verdict, original_id=finding.id, original_algorithm=finding.crypto.algorithm
        )
        if verdict == "true_positive":
            resolved = _resolve(finding, result, mark, policy)
            if resolved.id not in taken:
                taken.add(resolved.id)
                out.append(resolved)
                continue
            mark = mark.model_copy(update={"verdict": "undetermined"})
        out.append(finding.model_copy(update={"triage": mark}))
    return out


def triage(
    findings: list[Finding], engagement: Engagement, policy: Policy, runner: Runner
) -> tuple[list[Finding], list[str]]:
    roots = engagement.repo_roots()
    by_repo: dict[str, list[Finding]] = {}
    for finding in findings:
        name = repo_name(finding.asset.location)
        if finding.confidence == "low" and finding.triage is None and name in roots:
            by_repo.setdefault(name, []).append(finding)

    current, notes = list(findings), []
    for name in sorted(by_repo):
        hits = by_repo[name]
        call = AgentCall(
            skill="pqc-triage",
            prompt=build_prompt(name, hits),
            schema=schema(policy),
            roots=(roots[name],),
            label=f"repo/{name}",
        )
        try:
            current = apply(current, runner(call), {hit.id for hit in hits}, policy)
        except AgentError as exc:
            notes.append(f"triage was skipped for repo/{name}: {exc}")
    return sorted(current, key=lambda f: f.id), notes
