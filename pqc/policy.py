"""Deterministic classification of an algorithm into a quantum risk category."""
from __future__ import annotations

from pathlib import Path
from typing import Optional

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from pqc.finding import QuantumRisk


class PolicyError(Exception):
    pass


class PolicyRule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    algorithms: list[str] = Field(min_length=1)
    functions: list[str] = Field(default_factory=list)
    max_key_size: Optional[int] = None
    quantum_risk: QuantumRisk

    def matches(self, algorithm: str, function: str, key_size: Optional[int]) -> bool:
        if algorithm.casefold() not in {a.casefold() for a in self.algorithms}:
            return False
        if self.functions and function not in self.functions:
            return False
        if self.max_key_size is not None:
            return key_size is not None and key_size <= self.max_key_size
        return True


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    profile: str = Field(min_length=1)
    references: list[str] = Field(default_factory=list)
    rules: list[PolicyRule] = Field(min_length=1)

    def classify(
        self, algorithm: str, function: str, key_size: Optional[int]
    ) -> tuple[str, str]:
        for rule in self.rules:
            if rule.matches(algorithm, function, key_size):
                return rule.quantum_risk, rule.id
        return "unknown", f"{self.profile}/unmatched"


def load_policy(profile: str, policy_dir: Path = Path("policy")) -> Policy:
    path = Path(policy_dir) / f"{profile}.yaml"
    if not path.is_file():
        raise PolicyError(f"policy profile {profile!r} not found at {path}")
    try:
        return Policy.model_validate(yaml.safe_load(path.read_text()))
    except (yaml.YAMLError, ValidationError) as exc:
        raise PolicyError(f"policy profile {profile!r} at {path} is invalid: {exc}") from exc
