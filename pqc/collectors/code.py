"""Code collector: runs Semgrep with the repo's rules and maps results to drafts."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from collections import defaultdict
from pathlib import Path
from typing import Callable, Iterable, Optional

from pqc.collectors.base import CollectorError, register
from pqc.engagement import Engagement

RULES_DIR = Path(__file__).resolve().parents[2] / "rules"
SEMGREP_TIMEOUT_SECONDS = 300
_JWT_EC_BITS = {"256": 256, "384": 384, "512": 521}
_CAPTURE = re.compile(r"\[(\w+)=([^\]]*)\]")


def _read_line(path: str, line: int) -> str:
    try:
        return Path(path).read_text(errors="replace").splitlines()[line - 1].strip()[:160]
    except (OSError, IndexError):
        return ""


def _captures(result: dict) -> dict[str, str]:
    """Values a rule captured, carried in its message as [name=value].

    Semgrep's JSON no longer includes metavariable bindings without a login,
    but it does interpolate them into the rule message.
    """
    message = result.get("extra", {}).get("message", "")
    return {name: value.strip("\"'`") for name, value in _CAPTURE.findall(message)}


def _algorithm(result: dict, meta: dict) -> tuple[str, Optional[int]]:
    captures = _captures(result)
    if meta.get("algorithm_from") == "jwt_alg":
        alg = captures.get("jwt_alg", "")
        if alg[:2] == "ES":
            return "ECDSA", _JWT_EC_BITS.get(alg[2:])
        if alg[:2] in ("RS", "PS"):
            return "RSA", None
        return "unknown", None
    raw = captures.get("key_size", "")
    key_size = int(raw) if raw.isdigit() and int(raw) > 0 else None
    return meta["algorithm"], key_size


def parse_semgrep(
    output: dict, repo: str, read_line: Callable[[str, int], str] = _read_line
) -> list[dict]:
    repo_root = Path(repo).resolve()
    grouped: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for result in output.get("results", []):
        meta = result.get("extra", {}).get("metadata", {}).get("pqc")
        if not meta:
            continue
        if not Path(result["path"]).resolve().is_relative_to(repo_root):
            continue
        grouped[(result["path"], meta["slug"])].append(result)

    drafts = []
    for (path, slug), results in sorted(grouped.items()):
        ordered = sorted(results, key=lambda r: r["start"]["line"])
        for occurrence, result in enumerate(ordered, start=1):
            meta = result["extra"]["metadata"]["pqc"]
            line = result["start"]["line"]
            algorithm, key_size = _algorithm(result, meta)
            snippet = read_line(path, line)
            drafts.append(
                {
                    "asset": {
                        "type": "source_code",
                        "name": Path(path).name,
                        "environment": "code",
                        "location": f"{path}#{slug}-{occurrence}",
                    },
                    "crypto": {
                        "function": meta["function"],
                        "algorithm": algorithm,
                        "key_size": key_size,
                    },
                    "evidence": (
                        f"{path}:{line}: {snippet}" if snippet else f"{path}:{line} (rule {slug})"
                    ),
                    "confidence": meta["confidence"],
                }
            )
    return drafts


def run_semgrep(repo: str) -> dict:
    binary = shutil.which("semgrep")
    if not binary:
        raise CollectorError("semgrep not found on PATH; run through `uv run` or install it")
    done = subprocess.run(
        [
            binary, "scan",
            "--config", str(RULES_DIR),
            "--json", "--quiet", "--metrics=off", "--disable-version-check",
            repo,
        ],
        capture_output=True,
        text=True,
        timeout=SEMGREP_TIMEOUT_SECONDS,
    )
    if done.returncode != 0:
        lines = (done.stderr or done.stdout or "").strip().splitlines()
        reason = lines[-1] if lines else "no output"
        raise CollectorError(f"semgrep exited {done.returncode} on {repo}: {reason}")
    try:
        return json.loads(done.stdout)
    except json.JSONDecodeError as exc:
        raise CollectorError(f"semgrep did not return JSON for {repo}: {exc}") from exc


class CodeCollector:
    name = "code"
    scope_kind = "repos"

    def collect(self, targets: list, engagement: Engagement) -> Iterable[dict]:
        for target in targets:
            engagement.require_in_scope("repos", target)
            yield from parse_semgrep(run_semgrep(str(target)), str(target))


register(CodeCollector())
