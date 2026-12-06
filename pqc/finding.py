"""The finding contract. Every collector's output ends up as one of these."""

from __future__ import annotations

import hashlib
import json
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

SCHEMA_VERSION = 2

QuantumRisk = Literal[
    "hndl",
    "signature",
    "weakened",
    "pre_standard",
    "adequate",
    "hybrid",
    "pqc",
    "no_pqc_support",
    "pqc_ready",
    "unknown",
]
CryptoFunction = Literal[
    "key_exchange",
    "encryption",
    "signature",
    "key_generation",
    "symmetric",
    "hash",
    "library",
    "unknown",
]
Confidence = Literal["high", "medium", "low"]
AssetType = Literal[
    "source_code",
    "tls_endpoint",
    "tls_certificate",
    "certificate_config",
    "issuer",
    "key",
    "library",
    "other",
]
RelationType = Literal["depends_on", "uses", "protects", "owned_by", "runs_in"]
Effort = Literal["low", "medium", "high", "very_high"]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Run(_Strict):
    id: str = Field(min_length=1)
    collected_at: str = Field(min_length=1)


class Asset(_Strict):
    type: AssetType
    name: str = Field(min_length=1)
    environment: str = Field(min_length=1)
    location: str = Field(min_length=1)


class Crypto(_Strict):
    function: CryptoFunction
    algorithm: str = Field(min_length=1)
    key_size: int | None = Field(default=None, gt=0)
    protocol: str | None = None
    quantum_risk: QuantumRisk
    policy_rule: str = Field(min_length=1)


class Certificate(_Strict):
    not_before: str
    not_after: str
    issuer: str
    subject: str
    fingerprint_sha256: str | None = None


class Library(_Strict):
    name: str = Field(min_length=1)
    version: str = Field(min_length=1)
    package: str = Field(min_length=1)


class Relation(_Strict):
    type: RelationType
    target: str = Field(min_length=1)


class Enrichment(_Strict):
    owner: str = "unknown"
    data_class: str = "unknown"
    shelf_life_years: int | Literal["unknown"] = "unknown"
    exposure: str = "unknown"
    changeability: str = "unknown"
    sources: list[str] = Field(default_factory=list)


class ScoreDetail(_Strict):
    """How a score was reached. `assumed` names the inputs that were unknown and
    took the policy default, so a reader can see which rankings rest on guesses."""

    effort: Effort
    assumed: list[str] = Field(default_factory=list)
    factors: dict[str, float] = Field(default_factory=dict)


class Triage(_Strict):
    """What the triage skill concluded about a low-confidence hit. A false
    positive stays in the findings, marked, for a person to confirm."""

    verdict: Literal["true_positive", "false_positive", "undetermined"]
    original_id: str = Field(min_length=1)
    original_algorithm: str = Field(min_length=1)


class Accepted(_Strict):
    """Someone accepted this finding, with a reason. It stays in the inventory
    and leaves the backlog."""

    reason: str = Field(min_length=1)
    by: str = Field(min_length=1)
    until: str | None = None


class Committed(_Strict):
    """Someone has committed to change this: who, by which remediation
    pattern, and by when."""

    owner: str = Field(min_length=1)
    path: str = Field(min_length=1)
    by: str = Field(min_length=1)
    overdue: bool = False


def stable_id(
    collector: str,
    location: str,
    function: str,
    algorithm: str,
    key_size: int | None,
) -> str:
    raw = "|".join(
        [collector, location, function, algorithm, "" if key_size is None else str(key_size)]
    )
    return f"{collector}:{hashlib.sha256(raw.encode()).hexdigest()[:12]}"


class Finding(_Strict):
    schema_version: Literal[2] = SCHEMA_VERSION
    id: str
    run: Run
    collector: str = Field(min_length=1)
    asset: Asset
    crypto: Crypto
    certificate: Certificate | None = None
    library: Library | None = None
    relations: list[Relation] = Field(default_factory=list)
    evidence: str = Field(min_length=1)
    confidence: Confidence
    enrichment: Enrichment = Field(default_factory=Enrichment)
    score: float | None = None
    score_detail: ScoreDetail | None = None
    triage: Triage | None = None
    accepted: Accepted | None = None
    commitment: Committed | None = None

    @model_validator(mode="after")
    def _id_matches_contents(self) -> Finding:
        expected = stable_id(
            self.collector,
            self.asset.location,
            self.crypto.function,
            self.crypto.algorithm,
            self.crypto.key_size,
        )
        if self.id != expected:
            raise ValueError(f"id {self.id!r} is not the stable id {expected!r}")
        return self

    @model_validator(mode="after")
    def _library_block_matches_function(self) -> Finding:
        if (self.crypto.function == "library") != (self.library is not None):
            raise ValueError(
                "a library block is required when, and only when, crypto.function is 'library'"
            )
        return self


if __name__ == "__main__":
    print(json.dumps(Finding.model_json_schema(), indent=2, sort_keys=True))
