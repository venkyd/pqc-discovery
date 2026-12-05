"""Score a run against seeded ground truth."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from pqc.finding import Finding


@dataclass
class EvalRow:
    collector: str
    expected: int = 0
    detected: int = 0
    findings: int = 0
    matched: int = 0

    @property
    def recall(self) -> float:
        return self.detected / self.expected if self.expected else 0.0

    @property
    def precision(self) -> float:
        return self.matched / self.findings if self.findings else 0.0


@dataclass
class EvalResult:
    rows: list[EvalRow] = field(default_factory=list)
    missed: list[str] = field(default_factory=list)
    unexpected: list[str] = field(default_factory=list)

    @property
    def recall(self) -> float:
        expected = sum(r.expected for r in self.rows)
        return sum(r.detected for r in self.rows) / expected if expected else 0.0

    @property
    def precision(self) -> float:
        findings = sum(r.findings for r in self.rows)
        return sum(r.matched for r in self.rows) / findings if findings else 0.0


def load_ground_truth(path: Path) -> list[dict]:
    data = yaml.safe_load(Path(path).read_text())
    if not isinstance(data, dict) or not isinstance(data.get("items"), list):
        raise ValueError(f"{path} must contain a list under 'items'")
    return data["items"]


def _matches(item: dict, finding: Finding) -> bool:
    if finding.collector != item["collector"] or finding.asset.location != item["location"]:
        return False
    if item.get("requires_triage"):
        if finding.triage is None or finding.triage.verdict != "true_positive":
            return finding.confidence == "low"
        if "algorithm_after_triage" not in item:
            return True
        wanted = str(item["algorithm_after_triage"]).casefold()
        if finding.crypto.algorithm.casefold() != wanted:
            return False
        return (
            "key_size_after_triage" not in item
            or finding.crypto.key_size == item["key_size_after_triage"]
        )
    if finding.crypto.algorithm.casefold() != str(item["algorithm"]).casefold():
        return False
    if "key_size" in item and finding.crypto.key_size != item["key_size"]:
        return False
    if "quantum_risk" in item and finding.crypto.quantum_risk != item["quantum_risk"]:
        return False
    return True


def evaluate(findings: list[Finding], items: list[dict]) -> EvalResult:
    rows: dict[str, EvalRow] = {}
    for item in items:
        rows.setdefault(item["collector"], EvalRow(item["collector"]))
    result = EvalResult(rows=list(rows.values()))

    scored = [f for f in findings if f.collector in rows]
    matched_ids: set[str] = set()
    for item in items:
        row = rows[item["collector"]]
        row.expected += 1
        hit = next(
            (f for f in scored if f.id not in matched_ids and _matches(item, f)), None
        )
        if hit:
            row.detected += 1
            matched_ids.add(hit.id)
        else:
            result.missed.append(item["id"])

    for finding in scored:
        row = rows[finding.collector]
        row.findings += 1
        if finding.id in matched_ids:
            row.matched += 1
        else:
            result.unexpected.append(finding.id)
    return result
