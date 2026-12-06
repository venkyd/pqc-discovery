"""Enrichment: who owns a repo, what data it handles, how long that data
matters, and how hard the code is to change.

The skill answers per repo and must cite a file for every field it fills. Code
accepts a field only if the cited file exists inside the repo (and, for an
owner, the name appears in it). Anything else stays unknown and is noted.
"""

from __future__ import annotations

import re
from pathlib import Path

from pydantic import BaseModel, ConfigDict, ValidationError

from pqc.agents import AgentCall, AgentError, Runner, repo_name
from pqc.engagement import Engagement
from pqc.finding import Enrichment, Finding

DATA_CLASSES = ("customer", "employee", "financial", "credentials", "internal", "public")
CHANGEABILITY = ("own", "configuration", "vendor", "hardware")
FIELDS = ("owner", "data_class", "shelf_life_years", "changeability")
MAX_CITED_FILE_BYTES = 1_000_000


def _cited(value_schema: dict) -> dict:
    return {
        "type": "object",
        "additionalProperties": False,
        "required": ["value", "source"],
        "properties": {"value": value_schema, "source": {"type": "string"}},
    }


SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": list(FIELDS),
    "properties": {
        "owner": _cited({"type": "string"}),
        "data_class": _cited({"enum": list(DATA_CLASSES) + ["unknown"]}),
        "shelf_life_years": _cited({"type": ["integer", "string"]}),
        "changeability": _cited({"enum": list(CHANGEABILITY) + ["unknown"]}),
    },
}


class _Cited(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    # bool is listed so that `true` reaches the per-field check instead of
    # failing the whole result.
    value: bool | int | str
    source: str


class _Output(BaseModel):
    model_config = ConfigDict(extra="forbid")

    owner: _Cited
    data_class: _Cited
    shelf_life_years: _Cited
    changeability: _Cited


def _cited_file(repo_root: Path, source: str) -> Path | None:
    name = source.strip()
    if not name:
        return None
    candidates = [name]
    if ":" in name:
        candidates.append(name.rsplit(":", 1)[0])  # "README.md:12"
    for candidate in candidates:
        try:
            resolved = (repo_root / candidate).resolve()
        except OSError:
            continue
        if resolved.is_file() and resolved.is_relative_to(repo_root):
            return resolved
    return None


# A name, handle or address. No markup, links or punctuation that could carry either.
_PLAIN_NAME = re.compile(r"[\w@.&'/ -]+")


def _problem(name: str, value: object) -> str | None:
    if name == "owner":
        ok = (
            isinstance(value, str)
            and 0 < len(value.strip()) <= 80
            and _PLAIN_NAME.fullmatch(value.strip()) is not None
        )
        return None if ok else "is not a plain name"
    if name == "data_class":
        return None if value in DATA_CLASSES else f"is not one of {', '.join(DATA_CLASSES)}"
    if name == "changeability":
        return None if value in CHANGEABILITY else f"is not one of {', '.join(CHANGEABILITY)}"
    ok = isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 100
    return None if ok else "is not a number of years"


def accept(output: object, repo_root: Path) -> tuple[dict, list[str]]:
    """Fields that pass every check, as {field: (value, cited file)}, and why
    each other field was dropped. Raises AgentError if the output is malformed."""
    try:
        parsed = _Output.model_validate(output)
    except ValidationError as exc:
        first = exc.errors()[0]
        where = ".".join(str(part) for part in first["loc"]) or "result"
        raise AgentError(f"the enrich result is not valid ({where}: {first['msg']})") from None

    accepted: dict = {}
    dropped: list[str] = []
    for name in FIELDS:
        item = getattr(parsed, name)
        value = item.value
        if value == "unknown":
            continue
        problem = _problem(name, value)
        cited = None
        if problem is None:
            cited = _cited_file(repo_root, item.source)
            if cited is None:
                problem = "cites a source that is not a file in the repository"
        if problem is None and name == "owner":
            try:
                text = ""
                if cited.stat().st_size <= MAX_CITED_FILE_BYTES:
                    text = cited.read_text(errors="replace").casefold()
            except OSError:
                problem = "cites a file that could not be read"
            else:
                if value.strip().lstrip("@").casefold() not in text:
                    problem = "names an owner that does not appear in the cited file"
        if problem is not None:
            dropped.append(f"{name} {problem}")
            continue
        if isinstance(value, str):
            value = value.strip()
        accepted[name] = (value, cited.relative_to(repo_root).as_posix())
    return accepted, dropped


def _apply(findings: list[Finding], repo: str, accepted: dict) -> list[Finding]:
    out = []
    for finding in findings:
        if repo_name(finding.asset.location) != repo:
            out.append(finding)
            continue
        data = finding.enrichment.model_dump()
        sources = list(data["sources"])
        for name, (value, source) in accepted.items():
            if data[name] == "unknown":
                data[name] = value
                sources.append(f"{name}: {repo}/{source}")
        data["sources"] = sources
        out.append(finding.model_copy(update={"enrichment": Enrichment(**data)}))
    return out


def enrich(
    findings: list[Finding], engagement: Engagement, runner: Runner
) -> tuple[list[Finding], list[str]]:
    roots = engagement.repo_roots()
    wanted = sorted({repo_name(f.asset.location) for f in findings} & set(roots))
    current, notes = list(findings), []
    for name in wanted:
        prompt = (
            f"Repository: {name}. Your working directory is its root.\n"
            "Report this repository's owner, the class of data it handles, how many "
            "years that data must stay confidential, and how changeable its code is.\n"
        )
        call = AgentCall(
            skill="pqc-enrich",
            prompt=prompt,
            schema=SCHEMA,
            roots=(roots[name],),
            label=f"repo/{name}",
        )
        try:
            accepted, dropped = accept(runner(call), roots[name])
        except AgentError as exc:
            notes.append(f"enrichment was skipped for repo/{name}: {exc}")
            continue
        notes.extend(f"enrichment for repo/{name}: {reason}; left unknown" for reason in dropped)
        current = _apply(current, name, accepted)
    return sorted(current, key=lambda f: f.id), notes
