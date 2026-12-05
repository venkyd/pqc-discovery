# Step 1: Contract, Code and TLS Collectors Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** One command against the lab (three sample repos, two TLS endpoints) produces validated findings, a CycloneDX CBOM and an eval score against seeded ground truth.

**Architecture:** A Python package `pqc` with a deterministic pipeline: engagement file → collectors emit draft records → the engine classifies each with the policy profile, assigns a stable id, validates it and writes outputs. Collectors are thin wrappers over proven tools (Semgrep for code, `openssl s_client` for TLS). No model calls in this step.

**Tech Stack:** Python 3.11+, uv, pydantic v2, PyYAML, cryptography, Semgrep, OpenSSL 3.5+ (host and lab), Docker Compose, pytest, cyclonedx-python-lib (test-only schema validation).

**Spec:** `docs/superpowers/specs/2026-12-05-pqc-discovery-accelerator-design.md` (build order step 1). Lab contents come from `PQC Discovery PoC Spec.md`.

## Global Constraints

- Collectors emit metadata only (algorithm, key size, location). Never key material.
- A collector refuses any target not listed in the engagement's `scope`. There is no bypass flag.
- Lab certificates and keys are generated at container startup, inside the container. None are written to the host or committed.
- Lab targets only. Nothing in this plan points at a system outside `localhost` and this repo.
- The model is not used anywhere in this step. Classification is `pqc/policy.py`, driven by `policy/nist.yaml`.
- Stable id: `<collector>:` plus the first 12 hex characters of SHA-256 over `collector|asset.location|crypto.function|crypto.algorithm|key_size` (empty string when key size is null).
- `quantum_risk` values: `hndl`, `signature`, `weakened`, `hybrid`, `pqc`, `unknown`.
- Outputs go to `engagements/<name>/out/`, which is git-ignored.
- Python floor 3.11. Host OpenSSL floor 3.5 for the TLS collector.
- Commit messages carry no Claude or Co-Authored-By attribution lines.
- Run everything from the repo root with `uv run ...`.

### Refinements to the spec made by this plan

- **Collectors yield draft dicts, not `Finding` objects.** The engine adds `id`, `run`, `collector`, `quantum_risk` and `policy_rule`, then validates. This is what lets the engine drop one invalid record without losing the rest.
- **Code locations carry no line number.** A code finding's `asset.location` is `<path>#<rule-slug>-<n>`, where `n` is the occurrence of that rule in that file. The line number goes in `evidence`. A line number in the location would change the stable id whenever code above it moved, and the drift check would report false new findings.
- **TLS probing uses `openssl s_client` directly,** not sslyze or testssl.sh. It reports the negotiated hybrid group and needs no extra dependency. Task 6 verifies this against the live lab before any parser code is written.
- **The engine calls each collector once per target,** so one unreachable endpoint fails only itself.
- **Deferred to step 2:** dependency-manifest scanning (it belongs with image SBOMs). **Deferred to step 3:** `policy/cnsa2.yaml` and scoring weights.

## Review Focus

Conditions the spec implies but does not spell out, most likely first. Each has a test in the task that owns the code.

1. **A TLS endpoint is down or times out.** Expected: that target is marked failed with a readable reason, other targets are still probed, outputs are still written, and the exit code is 1. (Tasks 4 and 6)
2. **The host `openssl` is LibreSSL or older than 3.5** (the macOS default). Expected: a clear error naming the required version; the code collector still runs. (Task 6)
3. **The engagement file is malformed:** bad YAML, unknown keys, an unknown collector, a repo path that does not exist, a TLS target without a port. Expected: one readable error before any collection starts, exit code 2. (Tasks 3 and 4)
4. **Semgrep is missing, exits non-zero, or the repo has nothing to scan.** Expected: missing or failing Semgrep fails the code surface with the reason; an empty repo yields zero findings and no error. (Task 5)
5. **A scoped repo contains a symlink pointing outside it.** Expected: nothing outside the repo's real path is reported. (Task 5)

## File Structure

| File | Responsibility |
| --- | --- |
| `pyproject.toml`, `.gitignore` | Project and tooling |
| `pqc/__init__.py` | Version |
| `pqc/finding.py` | Finding model, stable id, JSON schema export |
| `schema/finding.schema.json` | Generated from the model; a test keeps it current |
| `pqc/policy.py`, `policy/nist.yaml` | Algorithm → quantum risk classification |
| `pqc/engagement.py` | Load and validate `engagement.yaml`, scope checks |
| `pqc/collectors/base.py` | Collector protocol, registry, `CollectorError` |
| `pqc/collectors/__init__.py` | Imports built-in collectors so they register |
| `pqc/engine.py` | Run collectors, finalize drafts, write `findings.json` and `run.json` |
| `pqc/cli.py` | `pqc run`, `pqc eval` |
| `pqc/collectors/code.py`, `rules/*.yaml` | Semgrep wrapper and rules |
| `pqc/collectors/tls.py` | `openssl s_client` wrapper and parser |
| `pqc/cbom.py` | CycloneDX 1.6 output |
| `pqc/evaluate.py`, `evals/ground_truth.yaml` | Recall and precision against seeded items |
| `lab/` | Sample repos, TLS containers, `up.sh`, `down.sh` |
| `engagements/lab/engagement.yaml` | The lab engagement |
| `tests/` | One test file per module, `helpers.py`, fixtures |

---

### Task 1: Project scaffold and the finding contract

**Files:**
- Create: `pyproject.toml`, `.gitignore`, `pqc/__init__.py`, `pqc/finding.py`, `schema/finding.schema.json`
- Create: `tests/__init__.py`, `tests/helpers.py`, `tests/test_finding.py`

**Interfaces:**
- Produces:
  - `pqc.finding.Finding` (pydantic model; `Finding.model_validate(dict)`, `.model_dump(mode="json")`)
  - `pqc.finding.stable_id(collector: str, location: str, function: str, algorithm: str, key_size: int | None) -> str`
  - `pqc.__version__: str`
  - `tests.helpers.finding_dict(**overrides) -> dict` (a valid finding record for tests)

- [ ] **Step 1: Create the project files**

`pyproject.toml`:

```toml
[project]
name = "pqc-discovery"
version = "0.1.0"
description = "Post-quantum cryptography discovery accelerator"
requires-python = ">=3.11"
dependencies = [
  "pydantic>=2.7",
  "pyyaml>=6",
  "cryptography>=43",
  "semgrep>=1.90",
]

[project.scripts]
pqc = "pqc.cli:main"

[dependency-groups]
dev = [
  "pytest>=8",
  "cyclonedx-python-lib[json-validation]>=8",
]

[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[tool.hatch.build.targets.wheel]
packages = ["pqc"]

[tool.pytest.ini_options]
testpaths = ["tests"]
pythonpath = ["."]
addopts = "-m 'not lab'"
markers = [
  "lab: needs the docker lab running (lab/up.sh)",
  "semgrep: runs the real semgrep binary",
]
```

`.gitignore`:

```
.venv/
__pycache__/
.pytest_cache/
engagements/*/out/
*.pem
*.key
```

`pqc/__init__.py`:

```python
__version__ = "0.1.0"
```

`tests/__init__.py`: empty file.

- [ ] **Step 2: Install and confirm the toolchain**

Run: `uv sync && uv run python -c "import pydantic, yaml, cryptography; print('ok')" && uv run semgrep --version`
Expected: `ok` and a Semgrep version number. If `uv sync` cannot install Semgrep on this platform, stop and report; do not substitute another scanner.

- [ ] **Step 3: Write the test helper and the failing tests**

`tests/helpers.py`:

```python
from pqc.finding import stable_id


def finding_dict(
    collector="tls",
    location="tls/localhost:8443/cert/0",
    function="signature",
    algorithm="RSA",
    key_size=2048,
    quantum_risk="signature",
    policy_rule="nist/classical-signature",
    asset_type="tls_certificate",
    confidence="high",
    **overrides,
):
    record = {
        "id": stable_id(collector, location, function, algorithm, key_size),
        "run": {"id": "run-1", "collected_at": "2026-12-05T10:00:00Z"},
        "collector": collector,
        "asset": {
            "type": asset_type,
            "name": "sample",
            "environment": "network",
            "location": location,
        },
        "crypto": {
            "function": function,
            "algorithm": algorithm,
            "key_size": key_size,
            "quantum_risk": quantum_risk,
            "policy_rule": policy_rule,
        },
        "evidence": "sample evidence",
        "confidence": confidence,
    }
    record.update(overrides)
    return record
```

`tests/test_finding.py`:

```python
import json
import re
from pathlib import Path

import pytest
from pydantic import ValidationError

from pqc.finding import Finding, stable_id
from tests.helpers import finding_dict


def test_valid_finding_gets_defaults():
    f = Finding.model_validate(finding_dict())
    assert f.schema_version == 2
    assert f.score is None
    assert f.enrichment.owner == "unknown"
    assert f.enrichment.shelf_life_years == "unknown"
    assert f.relations == []
    assert f.certificate is None


def test_stable_id_format_and_determinism():
    a = stable_id("tls", "tls/localhost:8443/cert/0", "signature", "RSA", 2048)
    b = stable_id("tls", "tls/localhost:8443/cert/0", "signature", "RSA", 2048)
    assert a == b
    assert re.fullmatch(r"tls:[0-9a-f]{12}", a)


def test_stable_id_changes_with_each_input():
    base = ("tls", "loc", "signature", "RSA", 2048)
    variants = [
        ("code", "loc", "signature", "RSA", 2048),
        ("tls", "other", "signature", "RSA", 2048),
        ("tls", "loc", "key_exchange", "RSA", 2048),
        ("tls", "loc", "signature", "ECDSA", 2048),
        ("tls", "loc", "signature", "RSA", 4096),
        ("tls", "loc", "signature", "RSA", None),
    ]
    ids = {stable_id(*v).split(":")[1] for v in variants}
    ids.add(stable_id(*base).split(":")[1])
    assert len(ids) == len(variants) + 1


def test_id_does_not_depend_on_run():
    one = Finding.model_validate(finding_dict())
    two = Finding.model_validate(
        finding_dict(run={"id": "run-2", "collected_at": "2027-01-01T00:00:00Z"})
    )
    assert one.id == two.id


def test_id_that_does_not_match_contents_is_rejected():
    with pytest.raises(ValidationError, match="stable id"):
        Finding.model_validate(finding_dict(id="tls:000000000000"))


@pytest.mark.parametrize(
    "overrides",
    [
        {"surprise": 1},
        {"evidence": ""},
        {"confidence": "certain"},
    ],
)
def test_invalid_records_are_rejected(overrides):
    with pytest.raises(ValidationError):
        Finding.model_validate(finding_dict(**overrides))


def test_unknown_quantum_risk_is_rejected():
    with pytest.raises(ValidationError):
        Finding.model_validate(finding_dict(quantum_risk="vulnerable"))


def test_key_material_field_is_rejected():
    record = finding_dict()
    record["crypto"]["private_key"] = "-----BEGIN PRIVATE KEY-----"
    with pytest.raises(ValidationError):
        Finding.model_validate(record)


def test_schema_file_is_current():
    on_disk = json.loads(Path("schema/finding.schema.json").read_text())
    assert on_disk == Finding.model_json_schema()
```

- [ ] **Step 4: Run the tests to verify they fail**

Run: `uv run pytest tests/test_finding.py -v`
Expected: collection error, `ModuleNotFoundError: No module named 'pqc.finding'`.

- [ ] **Step 5: Implement the model**

`pqc/finding.py`:

```python
"""The finding contract. Every collector's output ends up as one of these."""
from __future__ import annotations

import hashlib
import json
from typing import Literal, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, model_validator

SCHEMA_VERSION = 2

QuantumRisk = Literal["hndl", "signature", "weakened", "hybrid", "pqc", "unknown"]
CryptoFunction = Literal[
    "key_exchange", "encryption", "signature", "key_generation",
    "symmetric", "hash", "unknown",
]
Confidence = Literal["high", "medium", "low"]
AssetType = Literal[
    "source_code", "tls_endpoint", "tls_certificate", "key", "library", "other",
]
RelationType = Literal["depends_on", "uses", "protects", "owned_by", "runs_in"]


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
    key_size: Optional[int] = Field(default=None, gt=0)
    protocol: Optional[str] = None
    quantum_risk: QuantumRisk
    policy_rule: str = Field(min_length=1)


class Certificate(_Strict):
    not_before: str
    not_after: str
    issuer: str
    subject: str


class Relation(_Strict):
    type: RelationType
    target: str = Field(min_length=1)


class Enrichment(_Strict):
    owner: str = "unknown"
    data_class: str = "unknown"
    shelf_life_years: Union[int, Literal["unknown"]] = "unknown"
    exposure: str = "unknown"
    changeability: str = "unknown"
    sources: list[str] = Field(default_factory=list)


def stable_id(
    collector: str,
    location: str,
    function: str,
    algorithm: str,
    key_size: Optional[int],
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
    certificate: Optional[Certificate] = None
    relations: list[Relation] = Field(default_factory=list)
    evidence: str = Field(min_length=1)
    confidence: Confidence
    enrichment: Enrichment = Field(default_factory=Enrichment)
    score: Optional[float] = None

    @model_validator(mode="after")
    def _id_matches_contents(self) -> "Finding":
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


if __name__ == "__main__":
    print(json.dumps(Finding.model_json_schema(), indent=2, sort_keys=True))
```

- [ ] **Step 6: Generate the schema file**

Run: `mkdir -p schema && uv run python -m pqc.finding > schema/finding.schema.json`

- [ ] **Step 7: Run the tests to verify they pass**

Run: `uv run pytest tests/test_finding.py -v`
Expected: all pass.

- [ ] **Step 8: Commit**

```bash
git add pyproject.toml uv.lock .gitignore pqc tests schema "PQC Discovery PoC Spec.md"
git commit -m "Add project scaffold and finding contract"
```

---

### Task 2: Policy classification

**Files:**
- Create: `policy/nist.yaml`, `pqc/policy.py`, `tests/test_policy.py`

**Interfaces:**
- Produces:
  - `pqc.policy.load_policy(profile: str, policy_dir: Path = Path("policy")) -> Policy`
  - `Policy.classify(algorithm: str, function: str, key_size: int | None) -> tuple[str, str]` returning `(quantum_risk, policy_rule)`
  - `pqc.policy.PolicyError`

- [ ] **Step 1: Write the failing tests**

`tests/test_policy.py`:

```python
import pytest

from pqc.policy import PolicyError, load_policy


@pytest.fixture(scope="module")
def nist():
    return load_policy("nist")


@pytest.mark.parametrize(
    "algorithm,function,key_size,risk,rule",
    [
        ("RSA", "signature", 2048, "signature", "nist/classical-signature"),
        ("ECDSA", "signature", 256, "signature", "nist/classical-signature"),
        ("Ed25519", "signature", None, "signature", "nist/classical-signature"),
        ("RSA", "key_generation", 2048, "hndl", "nist/classical-key-establishment"),
        ("RSA", "encryption", 4096, "hndl", "nist/classical-key-establishment"),
        ("X25519", "key_exchange", None, "hndl", "nist/classical-key-establishment"),
        ("secp256r1", "key_exchange", None, "hndl", "nist/classical-key-establishment"),
        ("X25519MLKEM768", "key_exchange", None, "hybrid", "nist/hybrid-key-establishment"),
        ("ML-KEM-768", "key_exchange", None, "pqc", "nist/pqc-key-establishment"),
        ("ML-DSA-65", "signature", None, "pqc", "nist/pqc-signature"),
        ("AES", "symmetric", 128, "weakened", "nist/weak-symmetric"),
    ],
)
def test_classification(nist, algorithm, function, key_size, risk, rule):
    assert nist.classify(algorithm, function, key_size) == (risk, rule)


def test_algorithm_match_ignores_case(nist):
    assert nist.classify("x25519mlkem768", "key_exchange", None)[0] == "hybrid"
    assert nist.classify("rsa", "signature", 2048)[0] == "signature"


def test_aes_256_is_not_weakened(nist):
    assert nist.classify("AES", "symmetric", 256) == ("unknown", "nist/unmatched")


def test_aes_with_unknown_key_size_is_not_assumed_weak(nist):
    assert nist.classify("AES", "symmetric", None) == ("unknown", "nist/unmatched")


def test_unrecognised_algorithm_is_unknown(nist):
    assert nist.classify("unknown", "unknown", None) == ("unknown", "nist/unmatched")
    assert nist.classify("ROT13", "encryption", None) == ("unknown", "nist/unmatched")


def test_missing_profile_raises():
    with pytest.raises(PolicyError, match="nope"):
        load_policy("nope")


def test_invalid_profile_raises(tmp_path):
    (tmp_path / "bad.yaml").write_text("profile: bad\nrules:\n  - id: x\n")
    with pytest.raises(PolicyError, match="bad"):
        load_policy("bad", tmp_path)
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `uv run pytest tests/test_policy.py -v`
Expected: `ModuleNotFoundError: No module named 'pqc.policy'`.

- [ ] **Step 3: Write the policy profile**

`policy/nist.yaml`:

```yaml
# NIST profile. Rules are evaluated top to bottom; the first match wins.
# A rule matches when the algorithm is listed (case-insensitive), the function
# is listed (or the rule lists no functions), and, if max_key_size is set, the
# key size is known and at or below it.
profile: nist
references:
  - FIPS 203 (ML-KEM)
  - FIPS 204 (ML-DSA)
  - FIPS 205 (SLH-DSA)
  - NIST IR 8547 (deprecate classical public-key algorithms 2030, disallow 2035)
rules:
  - id: nist/hybrid-key-establishment
    algorithms: [X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024]
    quantum_risk: hybrid

  - id: nist/pqc-key-establishment
    algorithms: [ML-KEM-512, ML-KEM-768, ML-KEM-1024, MLKEM512, MLKEM768, MLKEM1024]
    quantum_risk: pqc

  - id: nist/pqc-signature
    algorithms: [ML-DSA-44, ML-DSA-65, ML-DSA-87, SLH-DSA]
    quantum_risk: pqc

  - id: nist/classical-signature
    algorithms: [RSA, ECDSA, DSA, EdDSA, Ed25519, Ed448]
    functions: [signature]
    quantum_risk: signature

  # key_generation is included on purpose: when a key is generated and its use
  # is not visible, assume it may protect confidentiality (harvest now, decrypt
  # later), which is the more urgent case.
  - id: nist/classical-key-establishment
    algorithms:
      [RSA, DH, ECDH, EC, ECDSA, X25519, X448,
       secp256r1, secp384r1, secp521r1, prime256v1, P-256, P-384, P-521,
       ffdhe2048, ffdhe3072, ffdhe4096]
    functions: [key_exchange, encryption, key_generation]
    quantum_risk: hndl

  - id: nist/weak-symmetric
    algorithms: [AES, DES, 3DES]
    max_key_size: 255
    quantum_risk: weakened
```

- [ ] **Step 4: Implement the loader and classifier**

`pqc/policy.py`:

```python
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
```

- [ ] **Step 5: Run the tests to verify they pass**

Run: `uv run pytest tests/test_policy.py -v`
Expected: all pass.

- [ ] **Step 6: Commit**

```bash
git add policy pqc/policy.py tests/test_policy.py
git commit -m "Add NIST policy profile and classifier"
```

---

### Task 3: Engagement file and scope enforcement

**Files:**
- Create: `pqc/engagement.py`, `tests/test_engagement.py`

**Interfaces:**
- Produces:
  - `pqc.engagement.load_engagement(path: Path) -> Engagement` (raises `EngagementError`)
  - `Engagement` fields: `name`, `tier`, `policy_profile`, `model_mode`, `scope`, `collectors`
  - `Engagement.targets(kind: str) -> list` where `kind` is `"repos"`, `"tls"`, `"kubernetes"` or `"ldap"`
  - `Engagement.require_in_scope(kind: str, target) -> None` (raises `ScopeError`)
  - `Engagement.path_in_scope(path: Path) -> bool` (true when the resolved path is inside a scoped repo)
  - `pqc.engagement.EngagementError`, `pqc.engagement.ScopeError`

Relative repo paths in an engagement file resolve against the current working directory, which is the repo root.

- [ ] **Step 1: Write the failing tests**

`tests/test_engagement.py`:

```python
from pathlib import Path

import pytest
import yaml

from pqc.engagement import EngagementError, ScopeError, load_engagement


def write(tmp_path, **overrides):
    repo = tmp_path / "repo"
    repo.mkdir(exist_ok=True)
    data = {
        "name": "lab",
        "tier": "small",
        "policy_profile": "nist",
        "model_mode": "off",
        "scope": {"repos": [str(repo)], "tls": ["localhost:8443"]},
        "collectors": ["code", "tls"],
    }
    data.update(overrides)
    path = tmp_path / "engagement.yaml"
    path.write_text(yaml.safe_dump(data))
    return path


def test_loads_valid_engagement(tmp_path):
    eng = load_engagement(write(tmp_path))
    assert eng.name == "lab"
    assert eng.targets("tls") == ["localhost:8443"]
    assert eng.targets("repos") == [str(tmp_path / "repo")]
    assert eng.targets("ldap") == []


def test_target_in_scope_passes(tmp_path):
    eng = load_engagement(write(tmp_path))
    eng.require_in_scope("tls", "localhost:8443")
    eng.require_in_scope("tls", "LOCALHOST:8443")
    eng.require_in_scope("repos", str(tmp_path / "repo"))


@pytest.mark.parametrize(
    "kind,target",
    [
        ("tls", "localhost:9999"),
        ("tls", "example.com:443"),
        ("repos", "/"),
        ("ldap", "localhost:1636"),
        ("nonsense", "x"),
    ],
)
def test_target_out_of_scope_is_refused(tmp_path, kind, target):
    eng = load_engagement(write(tmp_path))
    with pytest.raises(ScopeError):
        eng.require_in_scope(kind, target)


def test_repo_scope_does_not_cover_parent_or_sibling(tmp_path):
    eng = load_engagement(write(tmp_path))
    (tmp_path / "repo2").mkdir()
    with pytest.raises(ScopeError):
        eng.require_in_scope("repos", str(tmp_path))
    with pytest.raises(ScopeError):
        eng.require_in_scope("repos", str(tmp_path / "repo2"))


def test_path_in_scope(tmp_path):
    eng = load_engagement(write(tmp_path))
    inside = tmp_path / "repo" / "a.py"
    inside.write_text("")
    outside = tmp_path / "secret.py"
    outside.write_text("")
    link = tmp_path / "repo" / "link.py"
    link.symlink_to(outside)
    assert eng.path_in_scope(inside)
    assert not eng.path_in_scope(outside)
    assert not eng.path_in_scope(link)


@pytest.mark.parametrize(
    "overrides,message",
    [
        ({"tier": "huge"}, "tier"),
        ({"model_mode": "maybe"}, "model_mode"),
        ({"name": "Has Spaces"}, "name"),
        ({"collectors": []}, "collectors"),
        ({"extra_key": 1}, "extra_key"),
        ({"scope": {"tls": ["localhost"]}}, "host:port"),
        ({"scope": {"tls": ["localhost:notaport"]}}, "host:port"),
        ({"scope": {"repos": ["/definitely/not/here"]}}, "not a directory"),
        ({"scope": {"bucket": ["x"]}}, "bucket"),
    ],
)
def test_invalid_engagement_gives_readable_error(tmp_path, overrides, message):
    with pytest.raises(EngagementError, match=message):
        load_engagement(write(tmp_path, **overrides))


def test_bad_yaml_gives_readable_error(tmp_path):
    path = tmp_path / "engagement.yaml"
    path.write_text("name: [unclosed")
    with pytest.raises(EngagementError, match="engagement.yaml"):
        load_engagement(path)


def test_empty_file_gives_readable_error(tmp_path):
    path = tmp_path / "engagement.yaml"
    path.write_text("")
    with pytest.raises(EngagementError):
        load_engagement(path)


def test_missing_file_gives_readable_error(tmp_path):
    with pytest.raises(EngagementError, match="not found"):
        load_engagement(tmp_path / "absent.yaml")
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `uv run pytest tests/test_engagement.py -v`
Expected: `ModuleNotFoundError: No module named 'pqc.engagement'`.

- [ ] **Step 3: Implement**

`pqc/engagement.py`:

```python
"""An engagement is one estate, described by one file. Scope is enforced here."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

_HOST_PORT = re.compile(r"^[A-Za-z0-9.\-]+:\d{1,5}$")


class EngagementError(Exception):
    pass


class ScopeError(Exception):
    pass


class Scope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    repos: list[str] = Field(default_factory=list)
    tls: list[str] = Field(default_factory=list)
    kubernetes: list[dict] = Field(default_factory=list)
    ldap: list[str] = Field(default_factory=list)

    @field_validator("tls", "ldap")
    @classmethod
    def _host_port(cls, values: list[str]) -> list[str]:
        for value in values:
            if not _HOST_PORT.match(value):
                raise ValueError(f"{value!r} must be host:port")
        return values

    @field_validator("repos")
    @classmethod
    def _repos_exist(cls, values: list[str]) -> list[str]:
        for value in values:
            if not Path(value).is_dir():
                raise ValueError(f"repo {value!r} is not a directory")
        return values


class Engagement(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(pattern=r"^[a-z0-9][a-z0-9-]*$")
    tier: Literal["small", "medium", "large"]
    policy_profile: str = Field(min_length=1)
    model_mode: Literal["on", "off"]
    scope: Scope
    collectors: list[str] = Field(min_length=1)

    def targets(self, kind: str) -> list:
        return list(getattr(self.scope, kind, []))

    def require_in_scope(self, kind: str, target) -> None:
        allowed = self.targets(kind)
        if kind == "repos":
            ok = Path(str(target)).resolve() in {Path(a).resolve() for a in allowed}
        elif kind in ("tls", "ldap"):
            ok = str(target).casefold() in {a.casefold() for a in allowed}
        else:
            ok = target in allowed
        if not ok:
            raise ScopeError(
                f"{kind} target {target!r} is not in the scope of engagement {self.name!r}"
            )

    def path_in_scope(self, path: Path) -> bool:
        resolved = Path(path).resolve()
        return any(
            resolved.is_relative_to(Path(repo).resolve()) for repo in self.scope.repos
        )


def load_engagement(path: Path) -> Engagement:
    path = Path(path)
    if not path.is_file():
        raise EngagementError(f"engagement file not found: {path}")
    try:
        data = yaml.safe_load(path.read_text())
    except yaml.YAMLError as exc:
        raise EngagementError(f"{path} is not valid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise EngagementError(f"{path} must contain a mapping at the top level")
    try:
        return Engagement.model_validate(data)
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()
        )
        raise EngagementError(f"{path} is invalid: {problems}") from exc
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `uv run pytest tests/test_engagement.py -v`
Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add pqc/engagement.py tests/test_engagement.py
git commit -m "Add engagement file loading and scope enforcement"
```

---

### Task 4: Collector registry, engine and `pqc run`

**Files:**
- Create: `pqc/collectors/__init__.py`, `pqc/collectors/base.py`, `pqc/engine.py`, `pqc/cli.py`
- Create: `tests/test_engine.py`, `tests/test_cli.py`

**Interfaces:**
- Consumes: `Finding`, `stable_id` (Task 1); `Policy`, `load_policy`, `PolicyError` (Task 2); `Engagement`, `load_engagement`, `EngagementError` (Task 3)
- Produces:
  - `pqc.collectors.base.Collector` protocol: attributes `name: str`, `scope_kind: str`; method `collect(targets: list, engagement: Engagement) -> Iterable[dict]`
  - `pqc.collectors.base.register(collector)`, `unregister(name)`, `get(name) -> Collector` (raises `UnknownCollector`)
  - `pqc.collectors.base.CollectorError`, `UnknownCollector`
  - `pqc.engine.run(engagement, policy, only=None, now=None) -> RunResult`
  - `RunResult.run_id: str`, `.findings: list[Finding]` (sorted by id), `.surfaces: list[SurfaceResult]`, `.ok: bool`
  - `SurfaceResult` fields: `collector`, `target`, `status` (`"ok"` or `"failed"`), `findings`, `dropped`, `error`
  - `pqc.engine.write_outputs(result: RunResult, out_dir: Path) -> None` writing `findings.json` and `run.json`
  - `pqc.cli.main(argv: list[str] | None = None) -> int`; exit codes: 0 all surfaces ok, 1 any surface failed, 2 configuration error

**Draft record shape** (what a collector yields; the engine fills in the rest):

```python
{
    "asset": {"type": ..., "name": ..., "environment": ..., "location": ...},
    "crypto": {"function": ..., "algorithm": ..., "key_size": ..., "protocol": ...},  # key_size, protocol optional
    "certificate": {...},   # optional
    "relations": [...],     # optional
    "evidence": "...",
    "confidence": "high" | "medium" | "low",
}
```

- [ ] **Step 1: Write the failing engine tests**

`tests/test_engine.py`:

```python
import json
from datetime import datetime, timezone

import pytest

from pqc.collectors import base
from pqc.engagement import Engagement
from pqc.engine import run, write_outputs
from pqc.policy import load_policy

NOW = datetime(2026, 12, 5, 10, 0, 0, tzinfo=timezone.utc)


def draft(target, algorithm="RSA", function="signature", key_size=2048, **extra):
    record = {
        "asset": {
            "type": "tls_certificate",
            "name": target,
            "environment": "network",
            "location": f"tls/{target}/cert/0",
        },
        "crypto": {"function": function, "algorithm": algorithm, "key_size": key_size},
        "evidence": f"certificate presented by {target}",
        "confidence": "high",
    }
    record.update(extra)
    return record


class Fake:
    name = "fake"
    scope_kind = "tls"

    def __init__(self, make=None, fail_on=None):
        self.make = make or (lambda t: [draft(t)])
        self.fail_on = fail_on
        self.seen = []

    def collect(self, targets, engagement):
        for target in targets:
            self.seen.append(target)
            if target == self.fail_on:
                raise RuntimeError("connection refused")
            yield from self.make(target)


@pytest.fixture
def engagement():
    return Engagement.model_validate(
        {
            "name": "lab",
            "tier": "small",
            "policy_profile": "nist",
            "model_mode": "off",
            "scope": {"tls": ["a:1", "b:2"]},
            "collectors": ["fake"],
        }
    )


@pytest.fixture
def policy():
    return load_policy("nist")


@pytest.fixture
def fake():
    def install(**kwargs):
        collector = Fake(**kwargs)
        base.register(collector)
        return collector

    yield install
    base.unregister("fake")


def test_run_finalizes_drafts(engagement, policy, fake):
    fake()
    result = run(engagement, policy, now=NOW)
    assert result.ok
    assert result.run_id == "2026-12-05T10:00:00Z-lab"
    assert len(result.findings) == 2
    f = result.findings[0]
    assert f.collector == "fake"
    assert f.id.startswith("fake:")
    assert f.crypto.quantum_risk == "signature"
    assert f.crypto.policy_rule == "nist/classical-signature"
    assert f.run.collected_at == "2026-12-05T10:00:00Z"
    assert [s.status for s in result.surfaces] == ["ok", "ok"]


def test_findings_are_sorted_by_id_and_stable_across_runs(engagement, policy, fake):
    fake()
    first = run(engagement, policy, now=NOW)
    second = run(engagement, policy, now=datetime(2027, 1, 1, tzinfo=timezone.utc))
    ids = [f.id for f in first.findings]
    assert ids == sorted(ids)
    assert ids == [f.id for f in second.findings]


def test_one_failing_target_does_not_stop_the_others(engagement, policy, fake):
    fake(fail_on="a:1")
    result = run(engagement, policy, now=NOW)
    assert not result.ok
    by_target = {s.target: s for s in result.surfaces}
    assert by_target["a:1"].status == "failed"
    assert "connection refused" in by_target["a:1"].error
    assert by_target["b:2"].status == "ok"
    assert [f.asset.name for f in result.findings] == ["b:2"]


def test_invalid_draft_is_dropped_and_the_rest_kept(engagement, policy, fake):
    def make(target):
        return [
            draft(target),
            draft(target, evidence=""),
            draft(target, private_key="secret"),
            {"asset": {}},
            "not a dict",
        ]

    fake(make=make)
    result = run(engagement, policy, now=NOW)
    assert len(result.findings) == 2
    assert all(s.dropped == 4 and s.findings == 1 for s in result.surfaces)
    assert result.ok


def test_duplicate_ids_are_dropped(engagement, policy, fake):
    fake(make=lambda t: [draft(t), draft(t)])
    result = run(engagement, policy, now=NOW)
    assert len(result.findings) == 2
    assert all(s.dropped == 1 for s in result.surfaces)


def test_only_filters_collectors(engagement, policy, fake):
    collector = fake()
    result = run(engagement, policy, only=["other"], now=NOW)
    assert collector.seen == []
    assert result.findings == []


def test_collector_with_no_targets_is_reported(policy, fake):
    fake()
    eng = Engagement.model_validate(
        {
            "name": "lab", "tier": "small", "policy_profile": "nist",
            "model_mode": "off", "scope": {}, "collectors": ["fake"],
        }
    )
    result = run(eng, policy, now=NOW)
    assert not result.ok
    assert "no targets" in result.surfaces[0].error


def test_unknown_collector_raises(engagement, policy):
    with pytest.raises(base.UnknownCollector, match="fake"):
        run(engagement, policy, now=NOW)


def test_write_outputs(engagement, policy, fake, tmp_path):
    fake(fail_on="a:1")
    result = run(engagement, policy, now=NOW)
    out = tmp_path / "out"
    write_outputs(result, out)
    findings = json.loads((out / "findings.json").read_text())
    summary = json.loads((out / "run.json").read_text())
    assert [f["id"] for f in findings] == [f.id for f in result.findings]
    assert summary["run_id"] == result.run_id
    assert summary["ok"] is False
    assert {s["target"]: s["status"] for s in summary["surfaces"]} == {
        "a:1": "failed",
        "b:2": "ok",
    }
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `uv run pytest tests/test_engine.py -v`
Expected: `ModuleNotFoundError: No module named 'pqc.collectors'`.

- [ ] **Step 3: Implement the registry**

`pqc/collectors/base.py`:

```python
"""Collector interface and registry."""
from __future__ import annotations

from typing import Iterable, Protocol

from pqc.engagement import Engagement


class CollectorError(Exception):
    """A collector could not examine a target."""


class UnknownCollector(Exception):
    pass


class Collector(Protocol):
    name: str
    scope_kind: str

    def collect(self, targets: list, engagement: Engagement) -> Iterable[dict]: ...


_REGISTRY: dict[str, Collector] = {}


def register(collector: Collector) -> None:
    _REGISTRY[collector.name] = collector


def unregister(name: str) -> None:
    _REGISTRY.pop(name, None)


def get(name: str) -> Collector:
    try:
        return _REGISTRY[name]
    except KeyError:
        known = ", ".join(sorted(_REGISTRY)) or "none"
        raise UnknownCollector(f"unknown collector {name!r} (available: {known})") from None
```

`pqc/collectors/__init__.py`:

```python
"""Importing this package registers the built-in collectors."""
```

- [ ] **Step 4: Implement the engine**

`pqc/engine.py`:

```python
"""Run collectors for an engagement and turn their drafts into validated findings."""
from __future__ import annotations

import json
import logging
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from pydantic import ValidationError

from pqc.collectors.base import get
from pqc.engagement import Engagement
from pqc.finding import Finding, stable_id
from pqc.policy import Policy

log = logging.getLogger("pqc")


@dataclass
class SurfaceResult:
    collector: str
    target: str
    status: str
    findings: int = 0
    dropped: int = 0
    error: Optional[str] = None


@dataclass
class RunResult:
    run_id: str
    findings: list[Finding] = field(default_factory=list)
    surfaces: list[SurfaceResult] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return all(s.status == "ok" for s in self.surfaces)


def _stamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def finalize(draft: dict, collector: str, run_meta: dict, policy: Policy) -> Finding:
    crypto = dict(draft["crypto"])
    risk, rule = policy.classify(
        crypto["algorithm"], crypto["function"], crypto.get("key_size")
    )
    crypto["quantum_risk"] = risk
    crypto["policy_rule"] = rule
    record = dict(draft)
    record.update(
        crypto=crypto,
        collector=collector,
        run=run_meta,
        id=stable_id(
            collector,
            draft["asset"]["location"],
            crypto["function"],
            crypto["algorithm"],
            crypto.get("key_size"),
        ),
    )
    return Finding.model_validate(record)


def run(
    engagement: Engagement,
    policy: Policy,
    only: Optional[list[str]] = None,
    now: Optional[datetime] = None,
) -> RunResult:
    now = now or datetime.now(timezone.utc)
    run_meta = {"id": f"{_stamp(now)}-{engagement.name}", "collected_at": _stamp(now)}
    result = RunResult(run_id=run_meta["id"])
    seen: set[str] = set()

    for name in engagement.collectors:
        if only and name not in only:
            continue
        collector = get(name)
        targets = engagement.targets(collector.scope_kind)
        if not targets:
            result.surfaces.append(
                SurfaceResult(name, "-", "failed", error="no targets in scope for this collector")
            )
            continue
        for target in targets:
            surface = SurfaceResult(name, str(target), "ok")
            result.surfaces.append(surface)
            try:
                engagement.require_in_scope(collector.scope_kind, target)
                drafts = list(collector.collect([target], engagement))
            except Exception as exc:  # one target failing must not stop the run
                surface.status = "failed"
                surface.error = f"{type(exc).__name__}: {exc}"
                log.error("%s failed on %s: %s", name, target, surface.error)
                continue
            for draft in drafts:
                try:
                    finding = finalize(draft, name, run_meta, policy)
                except (ValidationError, KeyError, TypeError, ValueError) as exc:
                    surface.dropped += 1
                    log.error("%s emitted an invalid record for %s: %s", name, target, exc)
                    continue
                if finding.id in seen:
                    surface.dropped += 1
                    log.error("%s emitted duplicate id %s", name, finding.id)
                    continue
                seen.add(finding.id)
                result.findings.append(finding)
                surface.findings += 1

    result.findings.sort(key=lambda f: f.id)
    return result


def write_outputs(result: RunResult, out_dir: Path) -> None:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "findings.json").write_text(
        json.dumps([f.model_dump(mode="json") for f in result.findings], indent=2) + "\n"
    )
    (out_dir / "run.json").write_text(
        json.dumps(
            {
                "run_id": result.run_id,
                "ok": result.ok,
                "surfaces": [asdict(s) for s in result.surfaces],
            },
            indent=2,
        )
        + "\n"
    )
```

- [ ] **Step 5: Run the engine tests to verify they pass**

Run: `uv run pytest tests/test_engine.py -v`
Expected: all pass.

- [ ] **Step 6: Write the failing CLI tests**

`tests/test_cli.py`:

```python
import json

import pytest
import yaml

from pqc.cli import main
from pqc.collectors import base
from tests.test_engine import Fake


def write_engagement(tmp_path, **overrides):
    data = {
        "name": "lab",
        "tier": "small",
        "policy_profile": "nist",
        "model_mode": "off",
        "scope": {"tls": ["a:1", "b:2"]},
        "collectors": ["fake"],
    }
    data.update(overrides)
    path = tmp_path / "engagement.yaml"
    path.write_text(yaml.safe_dump(data))
    return path


@pytest.fixture
def fake():
    def install(**kwargs):
        base.register(Fake(**kwargs))

    yield install
    base.unregister("fake")


def test_run_writes_outputs_next_to_the_engagement(tmp_path, fake, capsys):
    fake()
    path = write_engagement(tmp_path)
    assert main(["run", str(path)]) == 0
    findings = json.loads((tmp_path / "out" / "findings.json").read_text())
    assert len(findings) == 2
    assert "2 findings" in capsys.readouterr().out


def test_run_exits_1_when_a_target_fails_but_still_writes(tmp_path, fake, capsys):
    fake(fail_on="a:1")
    path = write_engagement(tmp_path)
    assert main(["run", str(path)]) == 1
    assert (tmp_path / "out" / "findings.json").is_file()
    assert "connection refused" in capsys.readouterr().out


@pytest.mark.parametrize(
    "overrides,message",
    [
        ({"collectors": ["nope"]}, "unknown collector"),
        ({"policy_profile": "absent"}, "policy profile"),
        ({"tier": "huge"}, "tier"),
    ],
)
def test_configuration_errors_exit_2_before_collecting(tmp_path, fake, capsys, overrides, message):
    fake()
    path = write_engagement(tmp_path, **overrides)
    assert main(["run", str(path)]) == 2
    assert message in capsys.readouterr().err
    assert not (tmp_path / "out").exists()


def test_missing_engagement_file_exits_2(tmp_path, capsys):
    assert main(["run", str(tmp_path / "absent.yaml")]) == 2
    assert "not found" in capsys.readouterr().err
```

- [ ] **Step 7: Run the CLI tests to verify they fail**

Run: `uv run pytest tests/test_cli.py -v`
Expected: `ModuleNotFoundError: No module named 'pqc.cli'`.

- [ ] **Step 8: Implement the CLI**

`pqc/cli.py`:

```python
"""Command line entry point: pqc run | eval."""
from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path
from typing import Optional

import pqc.collectors  # noqa: F401  (registers built-in collectors)
from pqc.collectors.base import UnknownCollector, get
from pqc.engagement import EngagementError, load_engagement
from pqc.engine import run, write_outputs
from pqc.policy import PolicyError, load_policy


def _out_dir(engagement_path: str) -> Path:
    return Path(engagement_path).parent / "out"


def _cmd_run(args: argparse.Namespace) -> int:
    try:
        engagement = load_engagement(Path(args.engagement))
        policy = load_policy(engagement.policy_profile)
        for name in engagement.collectors:
            get(name)
    except (EngagementError, PolicyError, UnknownCollector) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    result = run(engagement, policy, only=args.only)
    out_dir = _out_dir(args.engagement)
    write_outputs(result, out_dir)

    for surface in result.surfaces:
        line = f"{surface.collector:8} {surface.target:40} {surface.status}"
        if surface.status == "ok":
            line += f"  {surface.findings} findings"
            if surface.dropped:
                line += f", {surface.dropped} dropped"
        else:
            line += f"  {surface.error}"
        print(line)
    print(f"{len(result.findings)} findings written to {out_dir}")
    return 0 if result.ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pqc")
    sub = parser.add_subparsers(dest="command", required=True)

    run_parser = sub.add_parser("run", help="run collectors for an engagement")
    run_parser.add_argument("engagement", help="path to engagement.yaml")
    run_parser.add_argument(
        "--only", action="append", help="run only this collector (repeatable)"
    )
    run_parser.set_defaults(func=_cmd_run)
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
```

- [ ] **Step 9: Run all tests to verify they pass**

Run: `uv run pytest -v`
Expected: all pass.

- [ ] **Step 10: Commit**

```bash
git add pqc/collectors pqc/engine.py pqc/cli.py tests/test_engine.py tests/test_cli.py
git commit -m "Add collector registry, engine and pqc run"
```

---

### Task 5: Sample repos, Semgrep rules and the code collector

**Files:**
- Create: `lab/repos/payments/{README.md,keys.py,vault.py,hashing.py}`
- Create: `lab/repos/auth/{package.json,tokens.js,config.js}`
- Create: `lab/repos/legacy/{go.mod,main.go}`
- Create: `rules/python.yaml`, `rules/javascript.yaml`, `rules/go.yaml`
- Create: `pqc/collectors/code.py`, `tests/test_code_collector.py`
- Modify: `pqc/collectors/__init__.py`

**Interfaces:**
- Consumes: `register`, `CollectorError` (Task 4); `Engagement.require_in_scope` (Task 3)
- Produces:
  - `pqc.collectors.code.parse_semgrep(output: dict, repo: str, read_line=...) -> list[dict]` (draft records)
  - `pqc.collectors.code.run_semgrep(repo: str) -> dict` (raises `CollectorError`)
  - `pqc.collectors.code.CodeCollector` registered as `"code"`, `scope_kind = "repos"`
  - Location format: `<path as Semgrep reports it>#<slug>-<n>`

**Rule metadata contract.** Every rule carries `metadata.pqc` with `slug`, `function`, `confidence`, and either `algorithm` (optionally with `key_size_metavar`) or `jwt_alg_metavar`. Results without `metadata.pqc` are ignored.

The five seeded items and the expected findings:

| File | Seed | Expected location suffix | Algorithm | Confidence |
| --- | --- | --- | --- | --- |
| `payments/keys.py` | RSA key generation | `#rsa-keygen-1` | RSA 2048 | high |
| `payments/vault.py` | Wrapped helper, dynamic import | `#dynamic-crypto-import-1` | unknown | low |
| `auth/tokens.js` | ECDSA JWT signing | `#jwt-sign-alg-1` | ECDSA 256 | high |
| `auth/config.js` | Hardcoded algorithm constant | `#jwt-alg-constant-1` | RSA | medium |
| `legacy/main.go` | RSA key generation | `#rsa-keygen-1` | RSA 2048 | high |

`payments/hashing.py` and `payments/README.md` are decoys and must produce nothing.

- [ ] **Step 1: Create the sample repos**

`lab/repos/payments/README.md`:

```markdown
# payments

Issues signed payment receipts. Receipts were historically signed with RSA.
This file mentions RSA and ECDSA in prose only and must not produce a finding.
```

`lab/repos/payments/keys.py`:

```python
"""Signing keys for payment receipts."""
from cryptography.hazmat.primitives.asymmetric import rsa


def generate_receipt_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)
```

`lab/repos/payments/vault.py`:

```python
"""Identity helper. The crypto call is reached indirectly on purpose (lab seed)."""
import importlib


def new_identity():
    ec = importlib.import_module("cryptography.hazmat.primitives.asymmetric.ec")
    make = getattr(ec, "generate_private_key")
    return make(ec.SECP256R1())
```

`lab/repos/payments/hashing.py`:

```python
"""Decoy: hashing only, no public-key cryptography. Not RSA."""
import hashlib


def receipt_digest(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()
```

`lab/repos/auth/package.json`:

```json
{
  "name": "auth",
  "version": "1.0.0",
  "private": true,
  "dependencies": {
    "jsonwebtoken": "^9.0.2"
  }
}
```

`lab/repos/auth/tokens.js`:

```javascript
const jwt = require("jsonwebtoken");

function issue(payload, privateKey) {
  return jwt.sign(payload, privateKey, { algorithm: "ES256", expiresIn: "1h" });
}

module.exports = { issue };
```

`lab/repos/auth/config.js`:

```javascript
// Algorithm accepted for tokens from the legacy partner API.
const LEGACY_ALG = "RS256";

module.exports = { LEGACY_ALG };
```

`lab/repos/legacy/go.mod`:

```
module example.com/legacy

go 1.22
```

`lab/repos/legacy/main.go`:

```go
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"fmt"
)

func main() {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	fmt.Println(key.N.BitLen())
}
```

- [ ] **Step 2: Write the Semgrep rules**

`rules/python.yaml`:

```yaml
rules:
  - id: pqc-python-rsa-keygen
    languages: [python]
    severity: WARNING
    message: RSA key generation
    pattern-either:
      - pattern: cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key(..., key_size=$BITS, ...)
      - pattern: rsa.generate_private_key(..., key_size=$BITS, ...)
    metadata:
      pqc:
        slug: rsa-keygen
        algorithm: RSA
        function: key_generation
        confidence: high
        key_size_metavar: "$BITS"

  - id: pqc-python-dynamic-crypto-import
    languages: [python]
    severity: INFO
    message: Crypto library loaded dynamically; the algorithm is not visible to pattern rules
    pattern: importlib.import_module("=~/^(cryptography|Crypto|nacl|ecdsa|rsa)(\.|$)/", ...)
    metadata:
      pqc:
        slug: dynamic-crypto-import
        algorithm: unknown
        function: unknown
        confidence: low
```

`rules/javascript.yaml`:

```yaml
rules:
  - id: pqc-js-jwt-sign-alg
    languages: [javascript, typescript]
    severity: WARNING
    message: JWT signed with a classical algorithm
    patterns:
      - pattern: '$JWT.sign($PAYLOAD, $KEY, {..., algorithm: "$ALG", ...})'
      - metavariable-regex:
          metavariable: $ALG
          regex: ^(RS|PS|ES)(256|384|512)$
    metadata:
      pqc:
        slug: jwt-sign-alg
        function: signature
        confidence: high
        jwt_alg_metavar: "$ALG"

  - id: pqc-js-jwt-alg-constant
    languages: [javascript, typescript]
    severity: WARNING
    message: Hardcoded classical JWT algorithm constant
    patterns:
      - pattern-either:
          - pattern: const $NAME = "$ALG"
          - pattern: let $NAME = "$ALG"
          - pattern: var $NAME = "$ALG"
      - metavariable-regex:
          metavariable: $ALG
          regex: ^(RS|PS|ES)(256|384|512)$
    metadata:
      pqc:
        slug: jwt-alg-constant
        function: signature
        confidence: medium
        jwt_alg_metavar: "$ALG"
```

`rules/go.yaml`:

```yaml
rules:
  - id: pqc-go-rsa-keygen
    languages: [go]
    severity: WARNING
    message: RSA key generation
    pattern: rsa.GenerateKey($RAND, $BITS)
    metadata:
      pqc:
        slug: rsa-keygen
        algorithm: RSA
        function: key_generation
        confidence: high
        key_size_metavar: "$BITS"
```

- [ ] **Step 3: Validate the rules against the repos by hand**

Run: `uv run semgrep scan --config rules --json --quiet --metrics=off --disable-version-check lab/repos | uv run python -c "import json,sys; d=json.load(sys.stdin); [print(r['path'], r['start']['line'], r['extra']['metadata']['pqc']['slug'], {k: v.get('abstract_content') for k, v in r['extra'].get('metavars', {}).items()}) for r in d['results']]; print('errors:', len(d['errors']))"`

Expected: exactly five lines, one per row of the seeded-items table, and `errors: 0`. The `$BITS` metavariable shows `2048` and `$ALG` shows `ES256` and `RS256` without quotes.

If a rule fails to parse or a seed is not matched, fix the rule (not the sample repo) and re-run. If `abstract_content` for `$ALG` includes surrounding quotes, do not change the rule; note it, because Step 5's implementation strips quotes for exactly this case.

- [ ] **Step 4: Write the failing tests**

`tests/test_code_collector.py`:

```python
import os
from pathlib import Path

import pytest

from pqc.collectors import code
from pqc.collectors.base import CollectorError
from pqc.engagement import Engagement, ScopeError


def result(path, line, slug, metavars=None, **pqc):
    meta = {"slug": slug, "function": "key_generation", "confidence": "high"}
    meta.update(pqc)
    return {
        "check_id": f"rules.{slug}",
        "path": path,
        "start": {"line": line, "col": 1},
        "end": {"line": line, "col": 10},
        "extra": {
            "message": "m",
            "metadata": {"pqc": meta},
            "metavars": {
                name: {"abstract_content": value} for name, value in (metavars or {}).items()
            },
        },
    }


def read_line(path, line):
    return f"source of {Path(path).name} line {line}"


def test_parses_key_size_from_metavariable():
    output = {
        "results": [
            result("repo/keys.py", 6, "rsa-keygen", {"$BITS": "2048"},
                   algorithm="RSA", key_size_metavar="$BITS")
        ]
    }
    (draft,) = code.parse_semgrep(output, "repo", read_line)
    assert draft == {
        "asset": {
            "type": "source_code",
            "name": "keys.py",
            "environment": "code",
            "location": "repo/keys.py#rsa-keygen-1",
        },
        "crypto": {"function": "key_generation", "algorithm": "RSA", "key_size": 2048},
        "evidence": "repo/keys.py:6: source of keys.py line 6",
        "confidence": "high",
    }


def test_non_literal_key_size_becomes_none():
    output = {
        "results": [
            result("repo/keys.py", 6, "rsa-keygen", {"$BITS": "settings.KEY_BITS"},
                   algorithm="RSA", key_size_metavar="$BITS")
        ]
    }
    (draft,) = code.parse_semgrep(output, "repo", read_line)
    assert draft["crypto"]["key_size"] is None


@pytest.mark.parametrize(
    "alg,algorithm,key_size",
    [
        ("ES256", "ECDSA", 256),
        ("ES512", "ECDSA", 521),
        ("RS256", "RSA", None),
        ("PS384", "RSA", None),
        ('"ES256"', "ECDSA", 256),
        ("HS256", "unknown", None),
    ],
)
def test_jwt_algorithm_mapping(alg, algorithm, key_size):
    output = {
        "results": [
            result("repo/tokens.js", 4, "jwt-sign-alg", {"$ALG": alg},
                   function="signature", jwt_alg_metavar="$ALG")
        ]
    }
    (draft,) = code.parse_semgrep(output, "repo", read_line)
    assert draft["crypto"]["algorithm"] == algorithm
    assert draft["crypto"]["key_size"] == key_size
    assert draft["crypto"]["function"] == "signature"


def test_occurrences_are_numbered_per_file_and_rule_in_line_order():
    output = {
        "results": [
            result("repo/a.py", 30, "rsa-keygen", algorithm="RSA"),
            result("repo/a.py", 10, "rsa-keygen", algorithm="RSA"),
            result("repo/b.py", 5, "rsa-keygen", algorithm="RSA"),
        ]
    }
    drafts = code.parse_semgrep(output, "repo", read_line)
    assert [(d["asset"]["location"], d["evidence"].split(":")[1]) for d in drafts] == [
        ("repo/a.py#rsa-keygen-1", "10"),
        ("repo/a.py#rsa-keygen-2", "30"),
        ("repo/b.py#rsa-keygen-1", "5"),
    ]


def test_location_survives_lines_moving():
    before = {"results": [result("repo/a.py", 10, "rsa-keygen", algorithm="RSA")]}
    after = {"results": [result("repo/a.py", 42, "rsa-keygen", algorithm="RSA")]}
    assert (
        code.parse_semgrep(before, "repo", read_line)[0]["asset"]["location"]
        == code.parse_semgrep(after, "repo", read_line)[0]["asset"]["location"]
    )


def test_results_without_pqc_metadata_are_ignored():
    other = result("repo/a.py", 1, "x", algorithm="RSA")
    other["extra"]["metadata"] = {"category": "style"}
    assert code.parse_semgrep({"results": [other]}, "repo", read_line) == []


def test_no_results_gives_no_drafts():
    assert code.parse_semgrep({"results": []}, "repo", read_line) == []
    assert code.parse_semgrep({}, "repo", read_line) == []


def test_evidence_falls_back_when_source_line_is_unreadable():
    output = {"results": [result("repo/a.py", 3, "rsa-keygen", algorithm="RSA")]}
    (draft,) = code.parse_semgrep(output, "repo", lambda p, n: "")
    assert draft["evidence"] == "repo/a.py:3 (rule rsa-keygen)"


def test_symlink_pointing_outside_the_repo_is_not_reported(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("x = 1\n")
    (repo / "link.py").symlink_to(outside)
    (repo / "real.py").write_text("x = 1\n")
    output = {
        "results": [
            result(str(repo / "link.py"), 1, "rsa-keygen", algorithm="RSA"),
            result(str(repo / "real.py"), 1, "rsa-keygen", algorithm="RSA"),
        ]
    }
    drafts = code.parse_semgrep(output, str(repo), read_line)
    assert [d["asset"]["name"] for d in drafts] == ["real.py"]


def test_missing_semgrep_binary_raises(monkeypatch):
    monkeypatch.setattr(code.shutil, "which", lambda name: None)
    with pytest.raises(CollectorError, match="semgrep"):
        code.run_semgrep("lab/repos/payments")


def test_semgrep_failure_raises_with_reason(monkeypatch):
    class Done:
        returncode = 2
        stdout = ""
        stderr = "line one\nfatal: invalid configuration"

    monkeypatch.setattr(code.shutil, "which", lambda name: "/usr/bin/semgrep")
    monkeypatch.setattr(code.subprocess, "run", lambda *a, **k: Done())
    with pytest.raises(CollectorError, match="invalid configuration"):
        code.run_semgrep("lab/repos/payments")


def test_semgrep_non_json_output_raises(monkeypatch):
    class Done:
        returncode = 0
        stdout = "not json"
        stderr = ""

    monkeypatch.setattr(code.shutil, "which", lambda name: "/usr/bin/semgrep")
    monkeypatch.setattr(code.subprocess, "run", lambda *a, **k: Done())
    with pytest.raises(CollectorError, match="JSON"):
        code.run_semgrep("lab/repos/payments")


def lab_engagement(repos):
    return Engagement.model_validate(
        {
            "name": "lab", "tier": "small", "policy_profile": "nist",
            "model_mode": "off", "scope": {"repos": repos}, "collectors": ["code"],
        }
    )


def test_collector_refuses_out_of_scope_repo(tmp_path):
    scoped = tmp_path / "scoped"
    other = tmp_path / "other"
    scoped.mkdir()
    other.mkdir()
    eng = lab_engagement([str(scoped)])
    with pytest.raises(ScopeError):
        list(code.CodeCollector().collect([str(other)], eng))


LAB_REPOS = ["lab/repos/payments", "lab/repos/auth", "lab/repos/legacy"]


@pytest.mark.semgrep
def test_real_semgrep_finds_every_seed_and_no_decoy():
    eng = lab_engagement(LAB_REPOS)
    drafts = list(code.CodeCollector().collect(LAB_REPOS, eng))
    found = {
        d["asset"]["location"]: (
            d["crypto"]["algorithm"], d["crypto"]["key_size"], d["confidence"]
        )
        for d in drafts
    }
    assert found == {
        "lab/repos/payments/keys.py#rsa-keygen-1": ("RSA", 2048, "high"),
        "lab/repos/payments/vault.py#dynamic-crypto-import-1": ("unknown", None, "low"),
        "lab/repos/auth/tokens.js#jwt-sign-alg-1": ("ECDSA", 256, "high"),
        "lab/repos/auth/config.js#jwt-alg-constant-1": ("RSA", None, "medium"),
        "lab/repos/legacy/main.go#rsa-keygen-1": ("RSA", 2048, "high"),
    }
    evidence = {d["asset"]["name"]: d["evidence"] for d in drafts}
    assert "generate_private_key" in evidence["keys.py"]
    assert evidence["keys.py"].startswith("lab/repos/payments/keys.py:6:")


@pytest.mark.semgrep
def test_real_semgrep_on_repo_with_nothing_to_scan(tmp_path):
    repo = tmp_path / "docs-only"
    repo.mkdir()
    (repo / "README.md").write_text("# nothing here mentions RSA in code\n")
    eng = lab_engagement([str(repo)])
    assert list(code.CodeCollector().collect([str(repo)], eng)) == []
```

- [ ] **Step 5: Run the tests to verify they fail**

Run: `uv run pytest tests/test_code_collector.py -v`
Expected: `ImportError: cannot import name 'code' from 'pqc.collectors'`.

- [ ] **Step 6: Implement the collector**

`pqc/collectors/code.py`:

```python
"""Code collector: runs Semgrep with the repo's rules and maps results to drafts."""
from __future__ import annotations

import json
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


def _read_line(path: str, line: int) -> str:
    try:
        return Path(path).read_text(errors="replace").splitlines()[line - 1].strip()[:160]
    except (OSError, IndexError):
        return ""


def _metavar(result: dict, name: str) -> str:
    value = result["extra"].get("metavars", {}).get(name, {}).get("abstract_content") or ""
    return value.strip("\"'`")


def _algorithm(result: dict, meta: dict) -> tuple[str, Optional[int]]:
    if "jwt_alg_metavar" in meta:
        alg = _metavar(result, meta["jwt_alg_metavar"])
        if alg[:2] == "ES":
            return "ECDSA", _JWT_EC_BITS.get(alg[2:])
        if alg[:2] in ("RS", "PS"):
            return "RSA", None
        return "unknown", None
    key_size = None
    if "key_size_metavar" in meta:
        raw = _metavar(result, meta["key_size_metavar"])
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
```

Replace `pqc/collectors/__init__.py` with:

```python
"""Importing this package registers the built-in collectors."""
from pqc.collectors import code  # noqa: F401
```

- [ ] **Step 7: Run the tests to verify they pass**

Run: `uv run pytest tests/test_code_collector.py -v`
Expected: all pass, including the two `semgrep`-marked tests.

If `test_real_semgrep_on_repo_with_nothing_to_scan` fails because Semgrep exits non-zero when it has no files to scan, handle exactly that case in `run_semgrep`: when the return code is non-zero and stdout parses as JSON whose `results` is an empty list and whose `errors` is an empty list, return that JSON instead of raising. Add no broader tolerance.

- [ ] **Step 8: Run the whole suite and commit**

Run: `uv run pytest -v`
Expected: all pass.

```bash
git add lab/repos rules pqc/collectors tests/test_code_collector.py
git commit -m "Add sample repos, Semgrep rules and code collector"
```

---

### Task 6: Lab TLS endpoints and the TLS collector

**Files:**
- Create: `lab/tls/Dockerfile`, `lab/tls/entrypoint.sh`, `lab/docker-compose.yml`, `lab/up.sh`, `lab/down.sh`
- Create: `tests/fixtures/tls/classical.txt`, `tests/fixtures/tls/hybrid.txt` (captured from the lab in Step 3)
- Create: `pqc/collectors/tls.py`, `tests/test_tls_collector.py`
- Modify: `pqc/collectors/__init__.py`

**Interfaces:**
- Consumes: `register`, `CollectorError` (Task 4); `Engagement.require_in_scope` (Task 3)
- Produces:
  - `pqc.collectors.tls.parse_version(text: str) -> tuple[int, int] | None`
  - `pqc.collectors.tls.find_openssl() -> str` (raises `CollectorError`)
  - `pqc.collectors.tls.probe(binary: str, target: str, timeout: int = 10) -> str`
  - `pqc.collectors.tls.parse_handshake(text: str, target: str) -> list[dict]` (raises `CollectorError` when no handshake completed)
  - `pqc.collectors.tls.TlsCollector` registered as `"tls"`, `scope_kind = "tls"`
  - Locations: `tls/<host:port>/key-exchange` and `tls/<host:port>/cert/<chain index>`

Lab endpoints:

| Service | Host port | Key exchange offered | Certificate |
| --- | --- | --- | --- |
| `tls-classical` | 8443 | X25519, secp256r1 | RSA 2048, valid 10 years |
| `tls-hybrid` | 8444 | X25519MLKEM768 only | ECDSA P-256, valid 1 year |

The hybrid endpoint keeps a classical certificate on purpose: hybrid key exchange with a classical signature is what real early adopters run, and it shows the two risks are tracked separately.

- [ ] **Step 1: Create the lab TLS services**

`lab/tls/Dockerfile`:

```dockerfile
FROM alpine:3.22
RUN apk add --no-cache openssl
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
EXPOSE 8443
ENTRYPOINT ["/entrypoint.sh"]
```

`lab/tls/entrypoint.sh`:

```sh
#!/bin/sh
# Generates a throwaway key and self-signed certificate inside the container,
# then serves TLS with the configured groups. Nothing is written to the host.
set -eu

case "$KEY_ALG" in
  rsa)
    openssl req -x509 -newkey rsa:2048 -nodes \
      -keyout /tmp/key.pem -out /tmp/cert.pem -days 3650 -subj "/CN=$CN"
    ;;
  ecdsa)
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
      -keyout /tmp/key.pem -out /tmp/cert.pem -days 365 -subj "/CN=$CN"
    ;;
  *)
    echo "unknown KEY_ALG: $KEY_ALG" >&2
    exit 1
    ;;
esac

exec openssl s_server -accept 8443 -cert /tmp/cert.pem -key /tmp/key.pem \
  -groups "$TLS_GROUPS" -www
```

`lab/docker-compose.yml`:

```yaml
name: pqc-lab
services:
  tls-classical:
    build: ./tls
    environment:
      KEY_ALG: rsa
      TLS_GROUPS: "X25519:secp256r1"
      CN: classical.lab
    ports:
      - "127.0.0.1:8443:8443"
    healthcheck: &tlscheck
      test: ["CMD-SHELL", "echo | openssl s_client -connect localhost:8443 >/dev/null 2>&1"]
      interval: 2s
      timeout: 5s
      retries: 15

  tls-hybrid:
    build: ./tls
    environment:
      KEY_ALG: ecdsa
      TLS_GROUPS: "X25519MLKEM768"
      CN: hybrid.lab
    ports:
      - "127.0.0.1:8444:8443"
    healthcheck: *tlscheck
```

`lab/up.sh`:

```sh
#!/bin/sh
set -eu
cd "$(dirname "$0")"
docker compose up -d --build --wait
docker compose ps
```

`lab/down.sh`:

```sh
#!/bin/sh
set -eu
cd "$(dirname "$0")"
docker compose down --volumes
```

Run: `chmod +x lab/up.sh lab/down.sh lab/tls/entrypoint.sh`

- [ ] **Step 2: Start the lab and confirm the OpenSSL versions**

Run: `lab/up.sh && docker compose -f lab/docker-compose.yml exec -T tls-hybrid openssl version`
Expected: both services `healthy`, and an OpenSSL version of 3.5 or later. If the image's OpenSSL is older than 3.5, the hybrid service will not start; change the base image tag to a newer Alpine release that ships 3.5 or later and re-run.

Find a host OpenSSL of 3.5 or later and export it for the next step. On this Mac:

Run: `export PQC_OPENSSL=/opt/homebrew/opt/openssl@3.6/bin/openssl && $PQC_OPENSSL version`
Expected: `OpenSSL 3.6.x ...`. On Linux use `export PQC_OPENSSL=$(command -v openssl)` and confirm it reports 3.5 or later.

- [ ] **Step 3: Capture real handshake output as fixtures (tool validation)**

This step is the spec's "confirm which tool reports the hybrid group" check. Do it before writing any parser code.

```bash
mkdir -p tests/fixtures/tls
$PQC_OPENSSL s_client -connect localhost:8443 -servername localhost \
  -groups X25519MLKEM768:X25519:secp256r1 -showcerts \
  </dev/null > tests/fixtures/tls/classical.txt 2>&1
$PQC_OPENSSL s_client -connect localhost:8444 -servername localhost \
  -groups X25519MLKEM768:X25519:secp256r1 -showcerts \
  </dev/null > tests/fixtures/tls/hybrid.txt 2>&1
grep -E "^(New, |Negotiated TLS1.3 group|Server Temp Key)" tests/fixtures/tls/*.txt
grep -c "BEGIN CERTIFICATE" tests/fixtures/tls/*.txt
grep -c "PRIVATE KEY" tests/fixtures/tls/*.txt
```

Expected:

- `classical.txt` contains `New, TLSv1.3, Cipher is ...` and `Negotiated TLS1.3 group: X25519`
- `hybrid.txt` contains `New, TLSv1.3, Cipher is ...` and `Negotiated TLS1.3 group: X25519MLKEM768`
- each file contains exactly one `BEGIN CERTIFICATE`
- `PRIVATE KEY` count is 0 for both files

**Stop and report if** either file has no `Negotiated TLS1.3 group:` line, or the hybrid file shows a classical group. That means `openssl s_client` does not report what this plan assumes, and the parser design in Step 6 needs to change before continuing. Paste the `grep` output in the report.

- [ ] **Step 4: Write the failing tests**

`tests/test_tls_collector.py`:

```python
from pathlib import Path

import pytest

from pqc.collectors import tls
from pqc.collectors.base import CollectorError
from pqc.engagement import Engagement, ScopeError

FIXTURES = Path("tests/fixtures/tls")


def by_location(drafts):
    return {d["asset"]["location"]: d for d in drafts}


def test_classical_endpoint():
    text = (FIXTURES / "classical.txt").read_text()
    drafts = by_location(tls.parse_handshake(text, "localhost:8443"))
    assert set(drafts) == {
        "tls/localhost:8443/key-exchange",
        "tls/localhost:8443/cert/0",
    }
    kex = drafts["tls/localhost:8443/key-exchange"]
    assert kex["asset"]["type"] == "tls_endpoint"
    assert kex["crypto"] == {
        "function": "key_exchange",
        "algorithm": "X25519",
        "key_size": None,
        "protocol": "TLS 1.3",
    }
    assert kex["confidence"] == "high"
    cert = drafts["tls/localhost:8443/cert/0"]
    assert cert["asset"]["type"] == "tls_certificate"
    assert cert["crypto"]["function"] == "signature"
    assert cert["crypto"]["algorithm"] == "RSA"
    assert cert["crypto"]["key_size"] == 2048
    assert cert["certificate"]["subject"] == "CN=classical.lab"
    assert cert["certificate"]["issuer"] == "CN=classical.lab"
    assert int(cert["certificate"]["not_after"][:4]) >= 2035
    assert cert["certificate"]["not_after"] in cert["evidence"]


def test_hybrid_endpoint():
    text = (FIXTURES / "hybrid.txt").read_text()
    drafts = by_location(tls.parse_handshake(text, "localhost:8444"))
    assert drafts["tls/localhost:8444/key-exchange"]["crypto"]["algorithm"] == "X25519MLKEM768"
    cert = drafts["tls/localhost:8444/cert/0"]
    assert cert["crypto"]["algorithm"] == "ECDSA"
    assert cert["crypto"]["key_size"] == 256
    assert cert["certificate"]["subject"] == "CN=hybrid.lab"


def test_no_key_material_in_drafts():
    for name, target in [("classical.txt", "localhost:8443"), ("hybrid.txt", "localhost:8444")]:
        drafts = tls.parse_handshake((FIXTURES / name).read_text(), target)
        assert "BEGIN" not in repr(drafts)


TLS12_ECDHE = """\
CONNECTED(00000003)
---
Server Temp Key: ECDH, prime256v1, 256 bits
---
New, TLSv1.2, Cipher is ECDHE-RSA-AES256-GCM-SHA384
"""

TLS12_X25519 = """\
Server Temp Key: X25519, 253 bits
New, TLSv1.2, Cipher is ECDHE-RSA-AES256-GCM-SHA384
"""

TLS12_STATIC_RSA = """\
New, TLSv1.2, Cipher is AES256-GCM-SHA384
"""


@pytest.mark.parametrize(
    "text,algorithm",
    [
        (TLS12_ECDHE, "prime256v1"),
        (TLS12_X25519, "X25519"),
        (TLS12_STATIC_RSA, "RSA"),
    ],
)
def test_tls12_key_exchange(text, algorithm):
    (kex,) = tls.parse_handshake(text, "h:1")
    assert kex["crypto"]["algorithm"] == algorithm
    assert kex["crypto"]["protocol"] == "TLS 1.2"


def test_tls13_without_group_line_is_unknown_not_guessed():
    (kex,) = tls.parse_handshake("New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n", "h:1")
    assert kex["crypto"]["algorithm"] == "unknown"
    assert kex["confidence"] == "low"


@pytest.mark.parametrize(
    "text",
    [
        "",
        "connect:errno=61\n",
        "40E7:error:0A000410:SSL routines:ssl3_read_bytes:handshake failure\n",
        "New, (NONE), Cipher is (NONE)\n",
    ],
)
def test_failed_handshake_raises(text):
    with pytest.raises(CollectorError, match="h:1"):
        tls.parse_handshake(text, "h:1")


def test_unparseable_certificate_is_reported_as_unknown():
    text = (
        "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n"
        "Negotiated TLS1.3 group: X25519\n"
        "-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydA==\n-----END CERTIFICATE-----\n"
    )
    drafts = by_location(tls.parse_handshake(text, "h:1"))
    cert = drafts["tls/h:1/cert/0"]
    assert cert["crypto"]["algorithm"] == "unknown"
    assert cert["confidence"] == "low"
    assert "certificate" not in cert


@pytest.mark.parametrize(
    "text,version",
    [
        ("OpenSSL 3.6.0 1 Oct 2025 (Library: OpenSSL 3.6.0 1 Oct 2025)", (3, 6)),
        ("OpenSSL 3.5.1 1 Jul 2025", (3, 5)),
        ("OpenSSL 1.1.1w  11 Sep 2023", (1, 1)),
        ("LibreSSL 3.3.6", None),
        ("", None),
    ],
)
def test_parse_version(text, version):
    assert tls.parse_version(text) == version


def test_find_openssl_rejects_old_versions(monkeypatch):
    monkeypatch.delenv("PQC_OPENSSL", raising=False)
    monkeypatch.setattr(tls, "_version_of", lambda binary: (3, 3))
    with pytest.raises(CollectorError, match="3.5"):
        tls.find_openssl()


def test_find_openssl_rejects_libressl(monkeypatch):
    monkeypatch.delenv("PQC_OPENSSL", raising=False)
    monkeypatch.setattr(tls, "_version_of", lambda binary: None)
    with pytest.raises(CollectorError, match="3.5"):
        tls.find_openssl()


def test_find_openssl_prefers_env_override(monkeypatch):
    monkeypatch.setenv("PQC_OPENSSL", "/custom/openssl")
    monkeypatch.setattr(
        tls, "_version_of", lambda binary: (3, 6) if binary == "/custom/openssl" else None
    )
    assert tls.find_openssl() == "/custom/openssl"


def test_env_override_that_is_too_old_is_an_error_not_a_fallback(monkeypatch):
    monkeypatch.setenv("PQC_OPENSSL", "/custom/openssl")
    monkeypatch.setattr(
        tls, "_version_of", lambda binary: (3, 0) if binary == "/custom/openssl" else (3, 6)
    )
    with pytest.raises(CollectorError, match="/custom/openssl"):
        tls.find_openssl()


def engagement(targets):
    return Engagement.model_validate(
        {
            "name": "lab", "tier": "small", "policy_profile": "nist",
            "model_mode": "off", "scope": {"tls": targets}, "collectors": ["tls"],
        }
    )


def test_collector_refuses_out_of_scope_target(monkeypatch):
    called = []
    monkeypatch.setattr(tls, "find_openssl", lambda: "openssl")
    monkeypatch.setattr(tls, "probe", lambda *a, **k: called.append(a) or "")
    with pytest.raises(ScopeError):
        list(tls.TlsCollector().collect(["example.com:443"], engagement(["localhost:8443"])))
    assert called == []


def test_collector_probes_and_parses(monkeypatch):
    text = (FIXTURES / "classical.txt").read_text()
    monkeypatch.setattr(tls, "find_openssl", lambda: "openssl")
    monkeypatch.setattr(tls, "probe", lambda binary, target, timeout=10: text)
    drafts = list(tls.TlsCollector().collect(["localhost:8443"], engagement(["localhost:8443"])))
    assert len(drafts) == 2


def test_probe_timeout_raises_collector_error(monkeypatch):
    def boom(*args, **kwargs):
        raise tls.subprocess.TimeoutExpired(cmd="openssl", timeout=1)

    monkeypatch.setattr(tls.subprocess, "run", boom)
    with pytest.raises(CollectorError, match="timed out"):
        tls.probe("openssl", "localhost:8443", timeout=1)


@pytest.mark.lab
def test_unreachable_endpoint_fails_cleanly():
    binary = tls.find_openssl()
    with pytest.raises(CollectorError, match="localhost:1"):
        tls.parse_handshake(tls.probe(binary, "localhost:1"), "localhost:1")
```

- [ ] **Step 5: Run the tests to verify they fail**

Run: `uv run pytest tests/test_tls_collector.py -v`
Expected: `ImportError: cannot import name 'tls' from 'pqc.collectors'`.

- [ ] **Step 6: Implement the collector**

`pqc/collectors/tls.py`:

```python
"""TLS collector: one handshake per endpoint with `openssl s_client`.

Records the negotiated key-exchange group and the public-key algorithm of each
certificate presented. Certificates are public; no key material is read.
"""
from __future__ import annotations

import os
import re
import subprocess
from typing import Iterable, Optional

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa

from pqc.collectors.base import CollectorError, register
from pqc.engagement import Engagement

MIN_OPENSSL = (3, 5)
OFFERED_GROUPS = "X25519MLKEM768:X25519:secp256r1"
_CANDIDATES = [
    "openssl",
    "/opt/homebrew/opt/openssl@3/bin/openssl",
    "/usr/local/opt/openssl@3/bin/openssl",
]

_VERSION = re.compile(r"^OpenSSL (\d+)\.(\d+)")
_NEW = re.compile(r"^New, (TLSv[\d.]+|SSLv3), Cipher is (\S+)", re.M)
_GROUP = re.compile(r"^Negotiated TLS1\.3 group: (\S+)", re.M)
_TEMP_KEY = re.compile(r"^Server Temp Key: (.+)$", re.M)
_PEM = re.compile(
    r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S
)


def parse_version(text: str) -> Optional[tuple[int, int]]:
    match = _VERSION.match(text.strip())
    return (int(match.group(1)), int(match.group(2))) if match else None


def _version_of(binary: str) -> Optional[tuple[int, int]]:
    try:
        done = subprocess.run(
            [binary, "version"], capture_output=True, text=True, timeout=10
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return parse_version(done.stdout)


def find_openssl() -> str:
    need = ".".join(str(n) for n in MIN_OPENSSL)
    override = os.environ.get("PQC_OPENSSL")
    if override:
        version = _version_of(override)
        if version is None or version < MIN_OPENSSL:
            raise CollectorError(
                f"PQC_OPENSSL={override} is not OpenSSL {need} or later"
            )
        return override
    for binary in _CANDIDATES:
        version = _version_of(binary)
        if version is not None and version >= MIN_OPENSSL:
            return binary
    raise CollectorError(
        f"no OpenSSL {need} or later found (needed to see hybrid key exchange); "
        "install it and set PQC_OPENSSL to the binary"
    )


def probe(binary: str, target: str, timeout: int = 10) -> str:
    host = target.rsplit(":", 1)[0]
    try:
        done = subprocess.run(
            [
                binary, "s_client",
                "-connect", target,
                "-servername", host,
                "-groups", OFFERED_GROUPS,
                "-showcerts",
            ],
            input="",
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        raise CollectorError(f"handshake with {target} timed out after {timeout}s") from None
    except OSError as exc:
        raise CollectorError(f"could not run {binary}: {exc}") from exc
    return done.stdout + "\n" + done.stderr


def _key_exchange(text: str, protocol: str, cipher: str) -> tuple[str, str]:
    """Returns (algorithm, confidence)."""
    group = _GROUP.search(text)
    if group:
        return group.group(1), "high"
    if protocol == "TLS 1.3":
        return "unknown", "low"
    temp = _TEMP_KEY.search(text)
    if temp:
        parts = [p.strip() for p in temp.group(1).split(",")]
        if parts[0] == "ECDH" and len(parts) > 1:
            return parts[1], "high"
        return parts[0], "high"
    return "RSA", "medium"  # TLS 1.2 or earlier with no ephemeral key: RSA key transport


def _public_key(cert: x509.Certificate) -> tuple[str, Optional[int]]:
    try:
        key = cert.public_key()
    except (UnsupportedAlgorithm, ValueError):
        return "unknown", None
    if isinstance(key, rsa.RSAPublicKey):
        return "RSA", key.key_size
    if isinstance(key, ec.EllipticCurvePublicKey):
        return "ECDSA", key.curve.key_size
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519", None
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448", None
    return "unknown", None


def _certificate_draft(pem: str, target: str, index: int, protocol: str) -> dict:
    location = f"tls/{target}/cert/{index}"
    try:
        cert = x509.load_pem_x509_certificate(pem.encode())
    except ValueError:
        return {
            "asset": {
                "type": "tls_certificate", "name": target,
                "environment": "network", "location": location,
            },
            "crypto": {"function": "signature", "algorithm": "unknown", "protocol": protocol},
            "evidence": f"certificate {index} presented by {target} could not be parsed",
            "confidence": "low",
        }
    algorithm, key_size = _public_key(cert)
    subject = cert.subject.rfc4514_string()
    not_after = cert.not_valid_after_utc.date().isoformat()
    return {
        "asset": {
            "type": "tls_certificate", "name": subject or target,
            "environment": "network", "location": location,
        },
        "crypto": {
            "function": "signature", "algorithm": algorithm,
            "key_size": key_size, "protocol": protocol,
        },
        "certificate": {
            "not_before": cert.not_valid_before_utc.date().isoformat(),
            "not_after": not_after,
            "issuer": cert.issuer.rfc4514_string(),
            "subject": subject,
        },
        "evidence": f"certificate {index} presented by {target}, not_after {not_after}",
        "confidence": "high" if algorithm != "unknown" else "low",
    }


def parse_handshake(text: str, target: str) -> list[dict]:
    new = _NEW.search(text)
    if not new:
        lines = [line for line in text.strip().splitlines() if line.strip()]
        reason = lines[-1][:200] if lines else "no output"
        raise CollectorError(f"TLS handshake with {target} did not complete: {reason}")
    protocol = new.group(1).replace("TLSv", "TLS ").replace("SSLv", "SSL ")
    cipher = new.group(2)
    algorithm, confidence = _key_exchange(text, protocol, cipher)
    drafts = [
        {
            "asset": {
                "type": "tls_endpoint", "name": target,
                "environment": "network", "location": f"tls/{target}/key-exchange",
            },
            "crypto": {
                "function": "key_exchange", "algorithm": algorithm,
                "key_size": None, "protocol": protocol,
            },
            "evidence": f"negotiated key exchange {algorithm} with cipher {cipher} over {protocol}",
            "confidence": confidence,
        }
    ]
    for index, pem in enumerate(_PEM.findall(text)):
        drafts.append(_certificate_draft(pem, target, index, protocol))
    return drafts


class TlsCollector:
    name = "tls"
    scope_kind = "tls"

    def collect(self, targets: list, engagement: Engagement) -> Iterable[dict]:
        for target in targets:
            engagement.require_in_scope("tls", target)
        binary = find_openssl()
        for target in targets:
            yield from parse_handshake(probe(binary, str(target)), str(target))


register(TlsCollector())
```

Replace `pqc/collectors/__init__.py` with:

```python
"""Importing this package registers the built-in collectors."""
from pqc.collectors import code, tls  # noqa: F401
```

- [ ] **Step 7: Run the tests to verify they pass**

Run: `uv run pytest tests/test_tls_collector.py -v && uv run pytest tests/test_tls_collector.py -m lab -v`
Expected: all pass, including the `lab`-marked unreachable-endpoint test in the second command.

- [ ] **Step 8: Run the whole suite and commit**

Run: `uv run pytest -v`
Expected: all pass.

```bash
git add lab/tls lab/docker-compose.yml lab/up.sh lab/down.sh tests/fixtures pqc/collectors tests/test_tls_collector.py
git commit -m "Add lab TLS endpoints and TLS collector"
```

---

### Task 7: CycloneDX CBOM

**Files:**
- Create: `pqc/cbom.py`, `tests/test_cbom.py`
- Modify: `pqc/cli.py` (write `cbom.json` in `_cmd_run`)
- Modify: `tests/test_cli.py` (assert `cbom.json` is written)

**Interfaces:**
- Consumes: `Finding` (Task 1); `tests.helpers.finding_dict`; `pqc.__version__`
- Produces: `pqc.cbom.build_cbom(findings: list[Finding], run_id: str) -> dict` (CycloneDX 1.6 JSON document)

Mapping:

| Finding | CBOM component |
| --- | --- |
| Any finding | `type: cryptographic-asset`, `bom-ref` = finding id, `evidence.occurrences[0].location` = `asset.location` |
| With `certificate` | `cryptoProperties.assetType: certificate` with `certificateProperties` |
| Without `certificate` | `cryptoProperties.assetType: algorithm` with `algorithmProperties.primitive` |
| All | `properties` named `pqc:*` carrying quantum risk, policy rule, confidence, collector, algorithm, key size |

The official CycloneDX 1.6 schema is the authority. If the validation test rejects the document, fix `build_cbom`, never the test.

- [ ] **Step 1: Write the failing tests**

`tests/test_cbom.py`:

```python
import json

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

from pqc.cbom import build_cbom
from pqc.finding import Finding
from tests.helpers import finding_dict


def findings():
    cert = finding_dict(
        certificate={
            "not_before": "2026-12-05",
            "not_after": "2036-12-02",
            "issuer": "CN=classical.lab",
            "subject": "CN=classical.lab",
        }
    )
    kex = finding_dict(
        location="tls/localhost:8444/key-exchange",
        function="key_exchange",
        algorithm="X25519MLKEM768",
        key_size=None,
        quantum_risk="hybrid",
        policy_rule="nist/hybrid-key-establishment",
        asset_type="tls_endpoint",
    )
    code = finding_dict(
        collector="code",
        location="lab/repos/payments/vault.py#dynamic-crypto-import-1",
        function="unknown",
        algorithm="unknown",
        key_size=None,
        quantum_risk="unknown",
        policy_rule="nist/unmatched",
        asset_type="source_code",
        confidence="low",
    )
    return [Finding.model_validate(f) for f in (cert, kex, code)]


def props(component):
    return {p["name"]: p["value"] for p in component["properties"]}


def test_document_is_valid_cyclonedx_1_6():
    doc = build_cbom(findings(), "run-1")
    errors = JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(doc))
    assert errors is None, str(errors)


def test_empty_run_is_still_a_valid_document():
    doc = build_cbom([], "run-1")
    assert doc["components"] == []
    assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(doc)) is None


def test_header():
    doc = build_cbom(findings(), "run-1")
    assert doc["bomFormat"] == "CycloneDX"
    assert doc["specVersion"] == "1.6"
    assert doc["serialNumber"].startswith("urn:uuid:")
    assert doc["metadata"]["tools"]["components"][0]["name"] == "pqc-discovery"


def test_one_component_per_finding_with_id_as_ref():
    fs = findings()
    doc = build_cbom(fs, "run-1")
    assert [c["bom-ref"] for c in doc["components"]] == [f.id for f in fs]
    assert all(c["type"] == "cryptographic-asset" for c in doc["components"])


def test_certificate_component():
    cert = build_cbom(findings(), "run-1")["components"][0]
    crypto = cert["cryptoProperties"]
    assert crypto["assetType"] == "certificate"
    assert crypto["certificateProperties"] == {
        "subjectName": "CN=classical.lab",
        "issuerName": "CN=classical.lab",
        "notValidBefore": "2026-12-05T00:00:00Z",
        "notValidAfter": "2036-12-02T00:00:00Z",
    }
    assert cert["evidence"]["occurrences"] == [{"location": "tls/localhost:8443/cert/0"}]
    assert props(cert) == {
        "pqc:quantum_risk": "signature",
        "pqc:policy_rule": "nist/classical-signature",
        "pqc:confidence": "high",
        "pqc:collector": "tls",
        "pqc:algorithm": "RSA",
        "pqc:key_size": "2048",
    }


def test_algorithm_components():
    _, kex, code = build_cbom(findings(), "run-1")["components"]
    assert kex["name"] == "X25519MLKEM768"
    assert kex["cryptoProperties"] == {
        "assetType": "algorithm",
        "algorithmProperties": {"primitive": "key-agree"},
    }
    assert "pqc:key_size" not in props(kex)
    assert code["cryptoProperties"]["algorithmProperties"]["primitive"] == "unknown"
    assert props(code)["pqc:quantum_risk"] == "unknown"


def test_same_input_gives_identical_output():
    assert build_cbom(findings(), "run-1") == build_cbom(findings(), "run-1")
    assert (
        build_cbom(findings(), "run-1")["serialNumber"]
        != build_cbom(findings(), "run-2")["serialNumber"]
    )
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `uv run pytest tests/test_cbom.py -v`
Expected: `ModuleNotFoundError: No module named 'pqc.cbom'`.

- [ ] **Step 3: Implement**

`pqc/cbom.py`:

```python
"""CycloneDX 1.6 cryptographic bill of materials, generated from findings."""
from __future__ import annotations

import uuid

from pqc import __version__
from pqc.finding import Finding

_NAMESPACE = uuid.UUID("6f1d2a9e-5c1b-4c7e-9a43-0d5f6f0b7c11")
_PRIMITIVE = {
    "signature": "signature",
    "key_exchange": "key-agree",
    "encryption": "pke",
    "symmetric": "block-cipher",
    "hash": "hash",
    "key_generation": "other",
    "unknown": "unknown",
}


def _name(finding: Finding) -> str:
    crypto = finding.crypto
    return f"{crypto.algorithm}-{crypto.key_size}" if crypto.key_size else crypto.algorithm


def _properties(finding: Finding) -> list[dict]:
    crypto = finding.crypto
    values = {
        "pqc:quantum_risk": crypto.quantum_risk,
        "pqc:policy_rule": crypto.policy_rule,
        "pqc:confidence": finding.confidence,
        "pqc:collector": finding.collector,
        "pqc:algorithm": crypto.algorithm,
    }
    if crypto.key_size:
        values["pqc:key_size"] = str(crypto.key_size)
    return [{"name": name, "value": value} for name, value in values.items()]


def _crypto_properties(finding: Finding) -> dict:
    cert = finding.certificate
    if cert:
        return {
            "assetType": "certificate",
            "certificateProperties": {
                "subjectName": cert.subject,
                "issuerName": cert.issuer,
                "notValidBefore": f"{cert.not_before}T00:00:00Z",
                "notValidAfter": f"{cert.not_after}T00:00:00Z",
            },
        }
    return {
        "assetType": "algorithm",
        "algorithmProperties": {"primitive": _PRIMITIVE[finding.crypto.function]},
    }


def _component(finding: Finding) -> dict:
    return {
        "type": "cryptographic-asset",
        "bom-ref": finding.id,
        "name": _name(finding),
        "cryptoProperties": _crypto_properties(finding),
        "evidence": {"occurrences": [{"location": finding.asset.location}]},
        "properties": _properties(finding),
    }


def build_cbom(findings: list[Finding], run_id: str) -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid5(_NAMESPACE, run_id)}",
        "version": 1,
        "metadata": {
            "tools": {
                "components": [
                    {"type": "application", "name": "pqc-discovery", "version": __version__}
                ]
            }
        },
        "components": [_component(f) for f in findings],
    }
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `uv run pytest tests/test_cbom.py -v`
Expected: all pass. If `test_document_is_valid_cyclonedx_1_6` fails, read the validator's error, correct the field in `build_cbom` to match the CycloneDX 1.6 schema, and update the affected shape assertions in this test file to the corrected shape.

- [ ] **Step 5: Write CBOM from the CLI**

In `tests/test_cli.py`, extend `test_run_writes_outputs_next_to_the_engagement` by adding these lines at the end of the function:

```python
    cbom = json.loads((tmp_path / "out" / "cbom.json").read_text())
    assert cbom["bomFormat"] == "CycloneDX"
    assert len(cbom["components"]) == 2
```

Run: `uv run pytest tests/test_cli.py::test_run_writes_outputs_next_to_the_engagement -v`
Expected: FAIL with `FileNotFoundError` for `cbom.json`.

In `pqc/cli.py`, add the imports:

```python
import json

from pqc.cbom import build_cbom
```

and in `_cmd_run`, directly after `write_outputs(result, out_dir)`, add:

```python
    (out_dir / "cbom.json").write_text(
        json.dumps(build_cbom(result.findings, result.run_id), indent=2) + "\n"
    )
```

- [ ] **Step 6: Run the whole suite and commit**

Run: `uv run pytest -v`
Expected: all pass.

```bash
git add pqc/cbom.py pqc/cli.py tests/test_cbom.py tests/test_cli.py
git commit -m "Add CycloneDX CBOM output"
```

---

### Task 8: Ground truth, eval harness and the lab engagement

**Files:**
- Create: `evals/ground_truth.yaml`, `pqc/evaluate.py`, `engagements/lab/engagement.yaml`, `README.md`
- Create: `tests/test_evaluate.py`, `tests/test_lab_e2e.py`
- Modify: `pqc/cli.py` (add `pqc eval`), `tests/test_cli.py`

**Interfaces:**
- Consumes: `Finding` (Task 1); `run`, `load_engagement`, `load_policy` (Tasks 2 to 4); `tests.helpers.finding_dict`
- Produces:
  - `pqc.evaluate.load_ground_truth(path: Path) -> list[dict]`
  - `pqc.evaluate.evaluate(findings: list[Finding], items: list[dict]) -> EvalResult`
  - `EvalResult.rows: list[EvalRow]`, `.missed: list[str]` (ground-truth ids), `.unexpected: list[str]` (finding ids), `.recall: float`, `.precision: float`
  - `EvalRow` fields: `collector`, `expected`, `detected`, `findings`, `matched`; properties `recall`, `precision`
  - CLI: `pqc eval <engagement.yaml> [--ground-truth PATH] [--min-recall FLOAT]`; exit 0 when overall recall meets the threshold, 1 when below, 2 when `findings.json` or the ground truth is missing

**Matching rule.** A finding matches a ground-truth item when collector and `asset.location` are equal, and:

- the item has `requires_triage: true` and the finding's confidence is `low`; or
- the algorithm is equal ignoring case, and `key_size` and `quantum_risk` are equal wherever the item states them.

Recall is detected items over expected items. Precision is matched findings over all findings from collectors that appear in the ground truth. The hybrid endpoint is a ground-truth item whose expected `quantum_risk` is `hybrid`, so the negative case is checked by classification, not by absence.

- [ ] **Step 1: Write the ground truth and the lab engagement**

`evals/ground_truth.yaml`:

```yaml
# Seeded cryptography in the lab. Every finding a collector reports should
# correspond to one item here; anything else counts against precision.
engagement: lab
items:
  - id: gt-code-payments-rsa-keygen
    collector: code
    location: lab/repos/payments/keys.py#rsa-keygen-1
    algorithm: RSA
    key_size: 2048
    quantum_risk: hndl

  # The wrapped helper. Pattern rules cannot see the algorithm; the code
  # collector must flag it at low confidence so the triage skill (step 3) can
  # resolve it to ECDSA P-256.
  - id: gt-code-payments-wrapped-helper
    collector: code
    location: lab/repos/payments/vault.py#dynamic-crypto-import-1
    requires_triage: true
    algorithm_after_triage: ECDSA
    key_size_after_triage: 256

  - id: gt-code-auth-jwt-es256
    collector: code
    location: lab/repos/auth/tokens.js#jwt-sign-alg-1
    algorithm: ECDSA
    key_size: 256
    quantum_risk: signature

  - id: gt-code-auth-alg-constant
    collector: code
    location: lab/repos/auth/config.js#jwt-alg-constant-1
    algorithm: RSA
    quantum_risk: signature

  - id: gt-code-legacy-rsa-keygen
    collector: code
    location: lab/repos/legacy/main.go#rsa-keygen-1
    algorithm: RSA
    key_size: 2048
    quantum_risk: hndl

  - id: gt-tls-classical-kex
    collector: tls
    location: tls/localhost:8443/key-exchange
    algorithm: X25519
    quantum_risk: hndl

  - id: gt-tls-classical-cert
    collector: tls
    location: tls/localhost:8443/cert/0
    algorithm: RSA
    key_size: 2048
    quantum_risk: signature

  # Negative case: hybrid key exchange must be classified hybrid, not flagged.
  - id: gt-tls-hybrid-kex
    collector: tls
    location: tls/localhost:8444/key-exchange
    algorithm: X25519MLKEM768
    quantum_risk: hybrid

  - id: gt-tls-hybrid-cert
    collector: tls
    location: tls/localhost:8444/cert/0
    algorithm: ECDSA
    key_size: 256
    quantum_risk: signature
```

`engagements/lab/engagement.yaml`:

```yaml
name: lab
tier: small
policy_profile: nist
model_mode: "off"
scope:
  repos:
    - lab/repos/payments
    - lab/repos/auth
    - lab/repos/legacy
  tls:
    - "localhost:8443"
    - "localhost:8444"
collectors: [code, tls]
```

(`model_mode` is quoted because unquoted `off` is a YAML boolean.)

- [ ] **Step 2: Write the failing tests**

`tests/test_evaluate.py`:

```python
from pathlib import Path

import pytest

from pqc.evaluate import evaluate, load_ground_truth
from pqc.finding import Finding
from tests.helpers import finding_dict

ITEMS = [
    {"id": "gt-cert", "collector": "tls", "location": "tls/a/cert/0",
     "algorithm": "RSA", "key_size": 2048, "quantum_risk": "signature"},
    {"id": "gt-kex", "collector": "tls", "location": "tls/a/key-exchange",
     "algorithm": "x25519mlkem768", "quantum_risk": "hybrid"},
    {"id": "gt-wrapped", "collector": "code", "location": "repo/vault.py#dynamic-crypto-import-1",
     "requires_triage": True},
]


def cert(**over):
    return finding_dict(location="tls/a/cert/0", **over)


def kex(**over):
    base = dict(
        location="tls/a/key-exchange", function="key_exchange", algorithm="X25519MLKEM768",
        key_size=None, quantum_risk="hybrid", policy_rule="nist/hybrid-key-establishment",
        asset_type="tls_endpoint",
    )
    base.update(over)
    return finding_dict(**base)


def wrapped(**over):
    base = dict(
        collector="code", location="repo/vault.py#dynamic-crypto-import-1",
        function="unknown", algorithm="unknown", key_size=None, quantum_risk="unknown",
        policy_rule="nist/unmatched", asset_type="source_code", confidence="low",
    )
    base.update(over)
    return finding_dict(**base)


def build(*records):
    return [Finding.model_validate(r) for r in records]


def test_perfect_run():
    result = evaluate(build(cert(), kex(), wrapped()), ITEMS)
    assert result.recall == 1.0
    assert result.precision == 1.0
    assert result.missed == []
    assert result.unexpected == []
    rows = {r.collector: r for r in result.rows}
    assert (rows["tls"].expected, rows["tls"].detected) == (2, 2)
    assert (rows["code"].expected, rows["code"].detected) == (1, 1)


def test_missed_item_lowers_recall():
    result = evaluate(build(cert(), wrapped()), ITEMS)
    assert result.recall == pytest.approx(2 / 3)
    assert result.missed == ["gt-kex"]
    assert result.precision == 1.0


def test_unexpected_finding_lowers_precision():
    extra = finding_dict(location="tls/a/cert/1")
    findings = build(cert(), kex(), wrapped(), extra)
    result = evaluate(findings, ITEMS)
    assert result.recall == 1.0
    assert result.precision == pytest.approx(3 / 4)
    assert result.unexpected == [findings[3].id]


@pytest.mark.parametrize(
    "record",
    [
        cert(algorithm="ECDSA"),
        cert(key_size=4096),
        cert(quantum_risk="hndl", policy_rule="nist/classical-key-establishment"),
        kex(quantum_risk="hndl", policy_rule="nist/classical-key-establishment"),
        wrapped(confidence="high"),
        cert(collector="code"),
    ],
)
def test_wrong_details_do_not_count_as_detected(record):
    result = evaluate(build(record), ITEMS)
    assert result.recall == 0.0
    assert len(result.unexpected) == 1


def test_item_without_key_size_accepts_any_key_size():
    items = [{"id": "gt", "collector": "tls", "location": "tls/a/cert/0", "algorithm": "RSA"}]
    assert evaluate(build(cert(key_size=4096)), items).recall == 1.0


def test_collectors_absent_from_ground_truth_are_not_scored():
    other = finding_dict(collector="k8s", location="cluster/x")
    result = evaluate(build(cert(), kex(), wrapped(), other), ITEMS)
    assert result.precision == 1.0
    assert {r.collector for r in result.rows} == {"tls", "code"}


def test_no_findings_is_zero_recall_not_a_crash():
    result = evaluate([], ITEMS)
    assert result.recall == 0.0
    assert result.precision == 0.0
    assert len(result.missed) == 3


def test_ground_truth_file_loads_and_is_well_formed():
    items = load_ground_truth(Path("evals/ground_truth.yaml"))
    assert len(items) == 9
    assert len({i["id"] for i in items}) == 9
    assert {i["collector"] for i in items} == {"code", "tls"}
    assert sum(1 for i in items if i.get("requires_triage")) == 1
    for item in items:
        assert item.get("requires_triage") or "algorithm" in item
```

`tests/test_lab_e2e.py`:

```python
"""End to end against the running lab. Run with: uv run pytest -m lab"""
from pathlib import Path

import pytest

import pqc.collectors  # noqa: F401
from pqc.engagement import load_engagement
from pqc.engine import run
from pqc.evaluate import evaluate, load_ground_truth
from pqc.policy import load_policy

pytestmark = pytest.mark.lab


def test_lab_run_finds_every_seed_with_no_extras():
    engagement = load_engagement(Path("engagements/lab/engagement.yaml"))
    result = run(engagement, load_policy(engagement.policy_profile))
    assert result.ok, [s for s in result.surfaces if s.status != "ok"]
    scored = evaluate(result.findings, load_ground_truth(Path("evals/ground_truth.yaml")))
    assert scored.missed == []
    assert scored.unexpected == []
    assert scored.recall == 1.0
    assert all(f.evidence and f.confidence and f.crypto.policy_rule for f in result.findings)


def test_two_lab_runs_give_the_same_ids():
    engagement = load_engagement(Path("engagements/lab/engagement.yaml"))
    policy = load_policy(engagement.policy_profile)
    first = [f.id for f in run(engagement, policy).findings]
    second = [f.id for f in run(engagement, policy).findings]
    assert first == second
```

Append to `tests/test_cli.py`:

```python
def test_eval_reports_and_passes(tmp_path, fake, capsys):
    fake()
    path = write_engagement(tmp_path)
    assert main(["run", str(path)]) == 0
    truth = tmp_path / "truth.yaml"
    truth.write_text(
        yaml.safe_dump(
            {
                "items": [
                    {"id": "gt-a", "collector": "fake", "location": "tls/a:1/cert/0",
                     "algorithm": "RSA", "key_size": 2048, "quantum_risk": "signature"},
                    {"id": "gt-b", "collector": "fake", "location": "tls/b:2/cert/0",
                     "algorithm": "RSA"},
                ]
            }
        )
    )
    capsys.readouterr()
    assert main(["eval", str(path), "--ground-truth", str(truth)]) == 0
    out = capsys.readouterr().out
    assert "fake" in out
    assert "100%" in out


def test_eval_fails_below_threshold_and_names_what_was_missed(tmp_path, fake, capsys):
    fake()
    path = write_engagement(tmp_path)
    assert main(["run", str(path)]) == 0
    truth = tmp_path / "truth.yaml"
    truth.write_text(
        yaml.safe_dump(
            {
                "items": [
                    {"id": "gt-a", "collector": "fake", "location": "tls/a:1/cert/0",
                     "algorithm": "RSA"},
                    {"id": "gt-missing", "collector": "fake", "location": "tls/zzz/cert/0",
                     "algorithm": "RSA"},
                ]
            }
        )
    )
    capsys.readouterr()
    assert main(["eval", str(path), "--ground-truth", str(truth)]) == 1
    assert "gt-missing" in capsys.readouterr().out


def test_eval_without_a_prior_run_exits_2(tmp_path, capsys):
    path = write_engagement(tmp_path)
    assert main(["eval", str(path), "--ground-truth", "evals/ground_truth.yaml"]) == 2
    assert "pqc run" in capsys.readouterr().err


def test_eval_with_missing_ground_truth_exits_2(tmp_path, fake, capsys):
    fake()
    path = write_engagement(tmp_path)
    assert main(["run", str(path)]) == 0
    assert main(["eval", str(path), "--ground-truth", str(tmp_path / "absent.yaml")]) == 2
```

- [ ] **Step 3: Run the tests to verify they fail**

Run: `uv run pytest tests/test_evaluate.py tests/test_cli.py -v`
Expected: `ModuleNotFoundError: No module named 'pqc.evaluate'`, and the new CLI tests fail on the unknown `eval` command.

- [ ] **Step 4: Implement the evaluator**

`pqc/evaluate.py`:

```python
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
        return finding.confidence == "low"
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
```

- [ ] **Step 5: Add `pqc eval` to the CLI**

In `pqc/cli.py`, add the imports:

```python
from pqc.evaluate import evaluate, load_ground_truth
from pqc.finding import Finding
```

Add this function above `build_parser`:

```python
def _cmd_eval(args: argparse.Namespace) -> int:
    findings_path = _out_dir(args.engagement) / "findings.json"
    if not findings_path.is_file():
        print(
            f"error: {findings_path} not found; run `pqc run {args.engagement}` first",
            file=sys.stderr,
        )
        return 2
    try:
        items = load_ground_truth(Path(args.ground_truth))
    except (OSError, ValueError) as exc:
        print(f"error: cannot read ground truth {args.ground_truth}: {exc}", file=sys.stderr)
        return 2

    findings = [Finding.model_validate(f) for f in json.loads(findings_path.read_text())]
    result = evaluate(findings, items)

    print(f"{'collector':10} {'expected':>8} {'detected':>8} {'recall':>7} {'findings':>8} {'precision':>9}")
    for row in result.rows:
        print(
            f"{row.collector:10} {row.expected:>8} {row.detected:>8} {row.recall:>7.0%} "
            f"{row.findings:>8} {row.precision:>9.0%}"
        )
    print(f"overall recall {result.recall:.0%}, precision {result.precision:.0%}")
    for missed in result.missed:
        print(f"missed: {missed}")
    for unexpected in result.unexpected:
        print(f"unexpected finding: {unexpected}")
    return 0 if result.recall >= args.min_recall else 1
```

In `build_parser`, before `return parser`, add:

```python
    eval_parser = sub.add_parser("eval", help="score the last run against ground truth")
    eval_parser.add_argument("engagement", help="path to engagement.yaml")
    eval_parser.add_argument("--ground-truth", default="evals/ground_truth.yaml")
    eval_parser.add_argument("--min-recall", type=float, default=0.9)
    eval_parser.set_defaults(func=_cmd_eval)
```

- [ ] **Step 6: Run the tests to verify they pass**

Run: `uv run pytest -v`
Expected: all pass.

- [ ] **Step 7: Run the lab end to end**

Run: `lab/up.sh && uv run pqc run engagements/lab/engagement.yaml && uv run pqc eval engagements/lab/engagement.yaml`

Expected output shape:

```
code     lab/repos/payments                       ok  2 findings
code     lab/repos/auth                           ok  2 findings
code     lab/repos/legacy                         ok  1 findings
tls      localhost:8443                           ok  2 findings
tls      localhost:8444                           ok  2 findings
9 findings written to engagements/lab/out
collector  expected detected  recall findings precision
code              5        5    100%        5      100%
tls               4        4    100%        4      100%
overall recall 100%, precision 100%
```

Then run: `uv run pytest -m lab -v`
Expected: all lab tests pass.

Then confirm the outputs are ignored and hold no key material:

Run: `git status --short engagements/ && grep -l "PRIVATE KEY" engagements/lab/out/* ; echo "exit $?"`
Expected: only `engagements/lab/engagement.yaml` listed as untracked, no file names printed by `grep`, and `exit 1`.

- [ ] **Step 8: Check failure behaviour by hand**

Run: `docker compose -f lab/docker-compose.yml stop tls-classical && uv run pqc run engagements/lab/engagement.yaml; echo "exit $?"`
Expected: the `localhost:8443` line shows `failed` with a reason, the other four surfaces show `ok`, 7 findings are written, and `exit 1`.

Run: `PQC_OPENSSL=/usr/bin/openssl uv run pqc run engagements/lab/engagement.yaml; echo "exit $?"`
Expected (on macOS, where `/usr/bin/openssl` is LibreSSL): both TLS lines show `failed` naming OpenSSL 3.5, the three code surfaces show `ok`, and `exit 1`.

Run: `lab/up.sh`
Expected: both services healthy again.

- [ ] **Step 9: Write the README**

`README.md`:

````markdown
# pqc-discovery

Finds quantum-vulnerable cryptography across an estate and turns it into an
evidence-backed inventory. Built as a reference implementation on a synthetic
lab, and structured so the same engine runs against a client estate described
by one engagement file.

Design: `docs/superpowers/specs/2026-12-05-pqc-discovery-accelerator-design.md`

## Status

Step 1 of 6: finding contract, policy classification, code and TLS collectors,
CycloneDX CBOM, eval against seeded ground truth. Kubernetes, LDAP, the graph,
scoring, agent skills, CI drift check and the migration blueprint follow.

## Requirements

- Python 3.11+ and [uv](https://docs.astral.sh/uv/)
- Docker with Compose
- OpenSSL 3.5 or later on the host (needed to see hybrid key exchange). The
  macOS system `openssl` is LibreSSL and will not work: `brew install openssl@3`
  and, if it is not found automatically, set `PQC_OPENSSL` to the binary.

## Quickstart

```bash
uv sync
lab/up.sh
uv run pqc run engagements/lab/engagement.yaml
uv run pqc eval engagements/lab/engagement.yaml
lab/down.sh
```

Outputs land in `engagements/lab/out/` (git-ignored):

| File | Contents |
| --- | --- |
| `findings.json` | Every finding, validated against `schema/finding.schema.json` |
| `cbom.json` | CycloneDX 1.6 cryptographic bill of materials |
| `run.json` | Which surfaces were examined and which failed |

`pqc run` exits 0 when every surface was examined, 1 when any failed (outputs
are still written), and 2 on a configuration error.

## What the lab contains

| Target | Seeded cryptography |
| --- | --- |
| `lab/repos/payments` (Python) | RSA-2048 key generation; a helper that loads its crypto library dynamically |
| `lab/repos/auth` (JavaScript) | ES256 JWT signing; a hardcoded RS256 constant |
| `lab/repos/legacy` (Go) | RSA-2048 key generation |
| `localhost:8443` | Classical key exchange (X25519), RSA-2048 certificate |
| `localhost:8444` | Hybrid key exchange (X25519MLKEM768), ECDSA P-256 certificate |

The expected results are in `evals/ground_truth.yaml`.

## Safety

- Collectors only examine targets listed in the engagement file's `scope`.
- Collectors record metadata (algorithm, key size, location), never key material.
- Lab keys and certificates are generated inside the containers at startup.
- Only point this at systems you are authorised to examine.

## Tests

```bash
uv run pytest            # unit tests, including real Semgrep runs
uv run pytest -m lab     # end to end, needs lab/up.sh
```
````

- [ ] **Step 10: Commit**

```bash
git add evals engagements/lab/engagement.yaml pqc/evaluate.py pqc/cli.py tests/test_evaluate.py tests/test_lab_e2e.py tests/test_cli.py README.md
git commit -m "Add ground truth, eval harness, lab engagement and README"
```

---

## Exit check for step 1

From the spec: both collectors emit valid findings for every seeded item in their surface.

- [ ] `uv run pytest -v` passes
- [ ] With the lab up, `uv run pytest -m lab -v` passes
- [ ] `uv run pqc eval engagements/lab/engagement.yaml` reports 100% recall and 100% precision
- [ ] The hybrid endpoint's key exchange is classified `hybrid`
- [ ] The wrapped helper appears as a low-confidence finding with `quantum_risk: unknown`
- [ ] `engagements/lab/out/cbom.json` validates as CycloneDX 1.6 (covered by `tests/test_cbom.py` on the same builder)
- [ ] `git status` shows nothing under `engagements/lab/out/` and no `.pem` or `.key` files
