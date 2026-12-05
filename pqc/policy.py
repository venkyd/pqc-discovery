"""Deterministic classification of an algorithm into a quantum risk category."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Optional

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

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


_VERSION = re.compile(r"(?:\d+:)?(\d+(?:\.\d+)*)")  # an RPM epoch ("1:") is not the version


def parse_version(text: str) -> Optional[tuple[int, ...]]:
    """Leading dotted number of a version string: '1.1.1t-r2' -> (1, 1, 1),
    '1:3.5.1-3.el10' -> (3, 5, 1)."""
    match = _VERSION.match(text.strip())
    return tuple(int(part) for part in match.group(1).split(".")) if match else None


class LibraryRule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    pqc_since: str

    @field_validator("pqc_since")
    @classmethod
    def _parses(cls, value: str) -> str:
        if parse_version(value) is None:
            raise ValueError(f"pqc_since {value!r} is not a version number")
        return value


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    profile: str = Field(min_length=1)
    references: list[str] = Field(default_factory=list)
    rules: list[PolicyRule] = Field(min_length=1)
    libraries: list[LibraryRule] = Field(default_factory=list)

    def classify(
        self, algorithm: str, function: str, key_size: Optional[int]
    ) -> tuple[str, str]:
        for rule in self.rules:
            if rule.matches(algorithm, function, key_size):
                return rule.quantum_risk, rule.id
        return "unknown", f"{self.profile}/unmatched"

    def classify_library(self, name: str, version: str) -> tuple[str, str]:
        have = parse_version(version)
        for rule in self.libraries:
            if rule.name.casefold() == name.casefold() and have is not None:
                need = parse_version(rule.pqc_since)
                return ("no_pqc_support" if have < need else "pqc_ready"), rule.id
        return "unknown", f"{self.profile}/unmatched"


def load_policy(profile: str, policy_dir: Path = Path("policy")) -> Policy:
    path = Path(policy_dir) / f"{profile}.yaml"
    if not path.is_file():
        raise PolicyError(f"policy profile {profile!r} not found at {path}")
    try:
        return Policy.model_validate(yaml.safe_load(path.read_text()))
    except (yaml.YAMLError, ValidationError) as exc:
        raise PolicyError(f"policy profile {profile!r} at {path} is invalid: {exc}") from exc
