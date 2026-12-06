"""Deterministic classification of an algorithm into a quantum risk category."""

from __future__ import annotations

import hashlib
import re
from datetime import date
from pathlib import Path
from typing import get_args

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from pqc.finding import Effort, QuantumRisk
from pqc.resources import data_dir


class PolicyError(Exception):
    pass


class PolicyRule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    algorithms: list[str] = Field(min_length=1)
    functions: list[str] = Field(default_factory=list)
    max_key_size: int | None = None
    quantum_risk: QuantumRisk

    def matches(self, algorithm: str, function: str, key_size: int | None) -> bool:
        if algorithm.casefold() not in {a.casefold() for a in self.algorithms}:
            return False
        if self.functions and function not in self.functions:
            return False
        if self.max_key_size is not None:
            return key_size is not None and key_size <= self.max_key_size
        return True


_VERSION = re.compile(r"(?:\d+:)?(\d+(?:\.\d+)*)")  # an RPM epoch ("1:") is not the version


def parse_version(text: str) -> tuple[int, ...] | None:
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


class ShelfLifeBand(BaseModel):
    model_config = ConfigDict(extra="forbid")

    min_years: int = Field(ge=0)
    factor: float = Field(ge=0, le=1)


class LifetimeBand(BaseModel):
    model_config = ConfigDict(extra="forbid")

    expires_from: str
    factor: float = Field(ge=0, le=1)

    @field_validator("expires_from")
    @classmethod
    def _is_a_date(cls, value: str) -> str:
        try:
            date.fromisoformat(value)
        except ValueError:
            raise ValueError(f"expires_from {value!r} is not a date (YYYY-MM-DD)") from None
        return value


class ScoringDefaults(BaseModel):
    model_config = ConfigDict(extra="forbid")

    exposure: str
    shelf_life_years: int = Field(ge=0)
    lifetime_factor: float = Field(ge=0, le=1)
    effort: Effort


class Scoring(BaseModel):
    model_config = ConfigDict(extra="forbid")

    risk_weight: dict[str, float]
    exposure_factor: dict[str, float]
    shelf_life_factor: list[ShelfLifeBand] = Field(min_length=1)
    lifetime_factor: list[LifetimeBand] = Field(min_length=1)
    effort: dict[str, Effort]
    defaults: ScoringDefaults

    @model_validator(mode="after")
    def _covers_every_case(self) -> Scoring:
        missing = sorted(set(get_args(QuantumRisk)) - set(self.risk_weight))
        if missing:
            raise ValueError(f"risk_weight is missing {', '.join(missing)}")
        if self.defaults.exposure not in self.exposure_factor:
            raise ValueError("defaults.exposure is not one of the exposure_factor entries")
        if not any(band.min_years == 0 for band in self.shelf_life_factor):
            raise ValueError("shelf_life_factor needs a band with min_years 0")
        if not any(band.expires_from == "0001-01-01" for band in self.lifetime_factor):
            raise ValueError("lifetime_factor needs a band with expires_from 0001-01-01")
        return self


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    profile: str = Field(min_length=1)
    version: str = Field(default="unversioned", pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:+-]{0,39}$")
    # "stock", or where a client's own file was found; set by load_policy.
    source: str = ""
    # The first 12 hex digits of the file's SHA-256; set by load_policy, not read from the file.
    digest: str = ""
    references: list[str] = Field(default_factory=list)
    rules: list[PolicyRule] = Field(min_length=1)
    libraries: list[LibraryRule] = Field(default_factory=list)
    scoring: Scoring | None = None

    def classify(self, algorithm: str, function: str, key_size: int | None) -> tuple[str, str]:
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

    def record(self) -> dict:
        """What a run stores so its classifications can be traced to this policy."""
        return {
            "profile": self.profile,
            "version": self.version,
            "digest": self.digest,
            "source": self.source,
        }

    @field_validator("version", mode="before")
    @classmethod
    def _version_as_text(cls, value: object) -> object:
        # YAML reads an unquoted 2027-01-15, 3 or 1.2 as a date or a number.
        if isinstance(value, bool):
            return value
        return str(value) if isinstance(value, (date, int, float)) else value

    def known_algorithms(self) -> list[str]:
        """Every algorithm name a rule lists, as spelled in the policy file."""
        return sorted({name for rule in self.rules for name in rule.algorithms})


_PROFILE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")


def load_policy(profile: str, policy_dir: Path | None = None, beside: Path | None = None) -> Policy:
    """Load a profile by name.

    With `policy_dir`, only that folder is read. Otherwise a `policy/` folder
    beside the engagement file (`beside`) is tried first, so a client can keep
    its own profile with its engagement, and then the stock profiles.
    """
    if not _PROFILE_NAME.fullmatch(profile or ""):
        raise PolicyError(f"policy profile {profile!r} is not a plain file name")
    stock = data_dir("policy")
    if policy_dir is not None:
        folders = [Path(policy_dir)]
    else:
        folders = ([Path(beside) / "policy"] if beside is not None else []) + [stock]
    path = next((f / f"{profile}.yaml" for f in folders if (f / f"{profile}.yaml").is_file()), None)
    if (
        path is not None
        and policy_dir is None
        and path.parent.resolve() != stock.resolve()
        and (stock / f"{profile}.yaml").is_file()
    ):
        # Otherwise a run under a client's rules would read as a stock run.
        raise PolicyError(
            f"{path} has the name of a stock profile ({profile}); give a profile kept beside "
            "the engagement file its own name"
        )
    if path is None:
        looked = " or ".join(str(f) for f in folders)
        raise PolicyError(f"policy profile {profile!r} not found in {looked}")
    try:
        raw = path.read_bytes()
        policy = Policy.model_validate(yaml.safe_load(raw))
    except (yaml.YAMLError, ValidationError, UnicodeDecodeError) as exc:
        raise PolicyError(f"policy profile {profile!r} at {path} is invalid: {exc}") from exc
    if policy.profile != profile:
        raise PolicyError(
            f"policy file {path} says its profile is {policy.profile!r}; it must be {profile!r}, "
            "the name of the file"
        )
    policy.digest = hashlib.sha256(raw).hexdigest()[:12]
    if policy_dir is not None:
        policy.source = "a named folder"
    else:
        same = path.parent.resolve() == stock.resolve()
        policy.source = "stock" if same else "beside the engagement file"
    return policy
