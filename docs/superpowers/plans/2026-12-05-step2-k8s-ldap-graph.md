# Step 2: Kubernetes, LDAP and the Graph Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The lab gains a Kubernetes cluster and an LDAP directory, two collectors cover them, and a SQLite graph answers four cross-environment questions about the findings.

**Architecture:** Two new collectors follow the step 1 pattern: thin wrappers over proven tools (`kubectl`, Syft, `openssl s_client`) that yield draft records. The finding contract grows three additive pieces (library findings, certificate fingerprints, relations already in the schema get used). A graph module loads `findings.json` into an embedded SQLite file and runs saved queries.

**Tech Stack:** As step 1, plus k3s (in a container), kubectl, Syft (binary or container), OpenLDAP (in a container), SQLite (Python standard library).

**Spec:** `docs/superpowers/specs/2026-12-05-pqc-discovery-accelerator-design.md` (build order step 2). Lab contents from `PQC Discovery PoC Spec.md`.

## Global Constraints

- All step 1 constraints still apply: metadata only, never key material; scope enforced in code; lab targets only; no model calls; outputs under the engagement's `out/`; no Claude attribution in commits; run from the repo root with `uv run ...`.
- The Kubernetes collector always passes an explicit `--kubeconfig` and `--context` taken from the engagement file. It never uses the machine's current context or default kubeconfig.
- The Kubernetes collector uses read verbs only (`get`). It reads the certificate field of TLS secrets through a `kubectl` JSONPath, so private keys never enter the Python process or any output.
- The lab's collector credential is a read-only service account, not the cluster admin kubeconfig. The admin kubeconfig never leaves the lab containers.
- Lab keys and certificates are generated inside containers at startup. The only files written to the host are public: the LDAP server certificate (pinned by the client repo) and the read-only kubeconfig. Both are git-ignored.
- Pinned third-party inputs: `rancher/k3s:v1.33.5-k3s1`, `anchore/syft:v1.57.2`, and `lab/k8s/vendor/cert-manager.crds.yaml` from cert-manager v1.21.3 (SHA-256 `29810b2a84c8ee0731a79679ee1dfd7e93cd750eb0244542eec47fa8700f2749`, resource definitions only, Apache-2.0). Nothing is downloaded and applied at lab start.
- New `quantum_risk` values: `no_pqc_support`, `pqc_ready`. New `crypto.function` value: `library`. New asset types: `certificate_config`, `issuer`.

### Refinements to the spec made by this plan

- **cert-manager is present as resource definitions only.** No controller runs. The seed creates the `ClusterIssuer`, `Certificate` and the secrets a controller would have produced. The collector's issuer-reading path is real; certificate issuance is not exercised.
- **Kubernetes scope names its namespaces.** A scope entry is `{kubeconfig, context, namespaces}`. The collector looks only in those namespaces.
- **Library findings.** A crypto library that cannot do PQC is a migration dependency, not a vulnerable algorithm. Such findings carry `crypto.function: library`, a `library` block (`name`, `version`, `package`), and `quantum_risk` of `no_pqc_support` or `pqc_ready`, decided by a `libraries` section in the policy file.
- **Certificate fingerprints.** `certificate.fingerprint_sha256` lets a relation target `fingerprint:<hex>`, which the graph resolves to every other asset presenting that certificate. This is how the client repo's pinned certificate links to the directory server.
- **Declared exposure.** An optional `exposure:` mapping in the engagement file (location prefix → `internet` or `internal`) records what a consultant knows and a probe cannot see. Collectors do not infer exposure.
- **Manifest scanning is limited to `go.mod`.** The Go toolchain version is the one manifest fact the policy can classify with certainty today. Other ecosystems are added when the policy has a defensible "PQC since" version for them.
- **`owners-by-risk` counts by risk category.** Scoring and owner inference arrive in step 3; until then every owner is `unknown` and "high-priority" means `hndl`, `signature` or `no_pqc_support`.

## Review Focus

1. **The cluster credential is missing, expired, or the cluster is down.** Expected: the Kubernetes surface is marked failed with a readable reason; code, TLS and LDAP surfaces still run. (Task 7)
2. **A cluster without cert-manager.** Expected: no error; secrets, the signing key and images are still reported. (Task 7)
3. **Private keys next to certificates:** a TLS secret's `tls.key`, or a `.pem` file holding both a certificate and a key. Expected: nothing from the key reaches a draft, output or log. (Tasks 4 and 7)
4. **An image cannot be examined** (Syft and Docker both missing, pull fails, odd image reference). Expected: a note on the surface naming the image; every other finding is kept. (Task 7)
5. **An LDAP port that is plaintext-only, closed, or not LDAP.** Expected: LDAPS is tried, then StartTLS, then a readable failure for that target only. (Task 5)
6. **Relations that form a cycle or point at nothing.** Expected: graph queries terminate and return what exists. (Task 8)

## File Structure

| File | Responsibility |
| --- | --- |
| `pqc/finding.py`, `schema/finding.schema.json` | Add library block, fingerprint, new enum values |
| `pqc/policy.py`, `policy/nist.yaml` | Library classification |
| `pqc/cbom.py` | Library findings as CycloneDX `library` components |
| `pqc/engagement.py` | Kubernetes targets, declared exposure |
| `pqc/engine.py` | Classify library drafts, apply declared exposure |
| `pqc/certs.py` | Shared certificate parsing (moved out of `tls.py`) |
| `pqc/collectors/tls.py` | Use `certs.py`; location prefix and StartTLS parameters |
| `pqc/collectors/code.py` | Certificate files and `go.mod` in repos |
| `pqc/collectors/ldap.py` | LDAPS and StartTLS probe |
| `pqc/collectors/k8s.py` | Secrets, cert-manager objects, signing key, image libraries |
| `pqc/graph.py` | SQLite loader and saved queries |
| `pqc/cli.py` | Write `graph.db`; `pqc graph` |
| `lab/ldap/`, `lab/k8s/`, `lab/docker-compose.yml`, `lab/up.sh` | New lab targets and seeding |
| `lab/repos/directory-client/` | Client app that pins the directory certificate |
| `evals/ground_truth.yaml`, `engagements/lab/engagement.yaml` | New seeded items and scope |

---

### Task 1: Contract additions for libraries and fingerprints

**Files:**
- Modify: `pqc/finding.py`, `pqc/policy.py`, `policy/nist.yaml`, `pqc/engine.py`, `pqc/cbom.py`, `schema/finding.schema.json`
- Test: `tests/test_finding.py`, `tests/test_policy.py`, `tests/test_engine.py`, `tests/test_cbom.py`

**Interfaces:**
- Produces:
  - `Finding.library: Optional[Library]` with `Library(name: str, version: str, package: str)`
  - `Certificate.fingerprint_sha256: Optional[str]`
  - `Policy.classify_library(name: str, version: str) -> tuple[str, str]` returning `(quantum_risk, policy_rule)`
  - A draft with a `library` key is classified by `classify_library`; its `crypto` must be `{"function": "library", "algorithm": <library name>}`

- [ ] **Step 1: Write the failing tests**

Append to `tests/test_finding.py`:

```python
def library_dict(**overrides):
    base = dict(
        collector="k8s",
        location="image/alpine:3.14/library/libcrypto1.1",
        function="library",
        algorithm="OpenSSL",
        key_size=None,
        quantum_risk="no_pqc_support",
        policy_rule="nist/openssl-pqc-since-3.5",
        asset_type="library",
        library={"name": "OpenSSL", "version": "1.1.1t-r2", "package": "libcrypto1.1"},
    )
    base.update(overrides)
    return finding_dict(**base)


def test_library_finding_is_valid():
    f = Finding.model_validate(library_dict())
    assert f.library.version == "1.1.1t-r2"
    assert f.crypto.quantum_risk == "no_pqc_support"


def test_pqc_ready_is_a_valid_risk():
    Finding.model_validate(library_dict(quantum_risk="pqc_ready"))


def test_library_function_requires_a_library_block():
    with pytest.raises(ValidationError, match="library"):
        Finding.model_validate(library_dict(library=None))


def test_library_block_requires_the_library_function():
    with pytest.raises(ValidationError, match="library"):
        Finding.model_validate(
            finding_dict(library={"name": "OpenSSL", "version": "3.0", "package": "openssl"})
        )


def test_certificate_fingerprint_is_optional():
    cert = {"not_before": "2026-01-01", "not_after": "2036-01-01", "issuer": "CN=a", "subject": "CN=a"}
    assert Finding.model_validate(finding_dict(certificate=cert)).certificate.fingerprint_sha256 is None
    with_fp = Finding.model_validate(
        finding_dict(certificate={**cert, "fingerprint_sha256": "ab" * 32})
    )
    assert with_fp.certificate.fingerprint_sha256 == "ab" * 32


@pytest.mark.parametrize("asset_type", ["certificate_config", "issuer"])
def test_new_asset_types(asset_type):
    Finding.model_validate(finding_dict(asset_type=asset_type))
```

Append to `tests/test_policy.py`:

```python
@pytest.mark.parametrize(
    "name,version,risk,rule",
    [
        ("OpenSSL", "1.1.1t-r2", "no_pqc_support", "nist/openssl-pqc-since-3.5"),
        ("openssl", "3.4.9", "no_pqc_support", "nist/openssl-pqc-since-3.5"),
        ("OpenSSL", "3.5", "pqc_ready", "nist/openssl-pqc-since-3.5"),
        ("OpenSSL", "3.5.0", "pqc_ready", "nist/openssl-pqc-since-3.5"),
        ("OpenSSL", "3.10.1", "pqc_ready", "nist/openssl-pqc-since-3.5"),
        ("Go", "1.22", "no_pqc_support", "nist/go-pqc-since-1.24"),
        ("Go", "1.24.3", "pqc_ready", "nist/go-pqc-since-1.24"),
        ("LibreSSL", "3.9", "unknown", "nist/unmatched"),
        ("OpenSSL", "unknown", "unknown", "nist/unmatched"),
        ("OpenSSL", "", "unknown", "nist/unmatched"),
    ],
)
def test_library_classification(nist, name, version, risk, rule):
    assert nist.classify_library(name, version) == (risk, rule)


def test_library_rule_with_unparseable_version_is_rejected(tmp_path):
    (tmp_path / "bad.yaml").write_text(
        "profile: bad\n"
        "rules:\n  - {id: r, algorithms: [RSA], quantum_risk: hndl}\n"
        "libraries:\n  - {id: l, name: OpenSSL, pqc_since: soon}\n"
    )
    with pytest.raises(PolicyError, match="pqc_since"):
        load_policy("bad", tmp_path)
```

Append to `tests/test_engine.py`:

```python
def library_draft(target, version="1.1.1t-r2"):
    return {
        "asset": {
            "type": "library", "name": f"libcrypto1.1 {version}",
            "environment": "kubernetes", "location": f"image/{target}/library/libcrypto1.1",
        },
        "crypto": {"function": "library", "algorithm": "OpenSSL"},
        "library": {"name": "OpenSSL", "version": version, "package": "libcrypto1.1"},
        "evidence": f"image {target} contains libcrypto1.1 {version}",
        "confidence": "high",
    }


def test_library_drafts_are_classified_by_version(engagement, policy, fake):
    fake(make=lambda t: [library_draft(t, "1.1.1t-r2" if t == "a:1" else "3.5.2")])
    result = run(engagement, policy, now=NOW)
    risks = {f.asset.location: f.crypto.quantum_risk for f in result.findings}
    assert risks == {
        "image/a:1/library/libcrypto1.1": "no_pqc_support",
        "image/b:2/library/libcrypto1.1": "pqc_ready",
    }
    assert all(f.crypto.policy_rule == "nist/openssl-pqc-since-3.5" for f in result.findings)


def test_library_id_does_not_change_when_the_version_does(engagement, policy, fake):
    fake(make=lambda t: [library_draft(t, "1.1.1")])
    before = [f.id for f in run(engagement, policy, now=NOW).findings]
    base.unregister("fake")
    fake(make=lambda t: [library_draft(t, "3.5.0")])
    assert [f.id for f in run(engagement, policy, now=NOW).findings] == before
```

Append to `tests/test_cbom.py`:

```python
def library_finding():
    return Finding.model_validate(
        finding_dict(
            collector="k8s",
            location="image/alpine:3.14/library/libcrypto1.1",
            function="library",
            algorithm="OpenSSL",
            key_size=None,
            quantum_risk="no_pqc_support",
            policy_rule="nist/openssl-pqc-since-3.5",
            asset_type="library",
            library={"name": "OpenSSL", "version": "1.1.1t-r2", "package": "libcrypto1.1"},
        )
    )


def test_library_finding_becomes_a_library_component():
    doc = build_cbom([library_finding()], "run-1")
    (component,) = doc["components"]
    assert component["type"] == "library"
    assert component["name"] == "libcrypto1.1"
    assert component["version"] == "1.1.1t-r2"
    assert "cryptoProperties" not in component
    assert props(component)["pqc:quantum_risk"] == "no_pqc_support"
    assert props(component)["pqc:library"] == "OpenSSL"
    assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(doc)) is None
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `uv run pytest tests/test_finding.py tests/test_policy.py tests/test_engine.py tests/test_cbom.py -q`
Expected: the new tests fail (validation errors for unknown values and fields, `AttributeError: classify_library`, `KeyError: 'library'` in the CBOM).

- [ ] **Step 3: Extend the finding model**

In `pqc/finding.py`:

Replace the `QuantumRisk`, `CryptoFunction` and `AssetType` definitions with:

```python
QuantumRisk = Literal[
    "hndl", "signature", "weakened", "hybrid", "pqc",
    "no_pqc_support", "pqc_ready", "unknown",
]
CryptoFunction = Literal[
    "key_exchange", "encryption", "signature", "key_generation",
    "symmetric", "hash", "library", "unknown",
]
Confidence = Literal["high", "medium", "low"]
AssetType = Literal[
    "source_code", "tls_endpoint", "tls_certificate", "certificate_config",
    "issuer", "key", "library", "other",
]
```

(The existing `Confidence` line is replaced by the one above; remove the old one.)

Replace the `Certificate` class and add `Library` after it:

```python
class Certificate(_Strict):
    not_before: str
    not_after: str
    issuer: str
    subject: str
    fingerprint_sha256: Optional[str] = None


class Library(_Strict):
    name: str = Field(min_length=1)
    version: str = Field(min_length=1)
    package: str = Field(min_length=1)
```

In `Finding`, add the field after `certificate`:

```python
    library: Optional[Library] = None
```

and add a second validator after `_id_matches_contents`:

```python
    @model_validator(mode="after")
    def _library_block_matches_function(self) -> "Finding":
        if (self.crypto.function == "library") != (self.library is not None):
            raise ValueError(
                "a library block is required when, and only when, crypto.function is 'library'"
            )
        return self
```

Run: `uv run python -m pqc.finding > schema/finding.schema.json`

- [ ] **Step 4: Add library classification to the policy**

Append to `policy/nist.yaml`:

```yaml

# Libraries: a version below pqc_since cannot do PQC at all, so everything
# built on it is blocked until it is upgraded. Only list a library when the
# first PQC-capable version is certain.
libraries:
  # OpenSSL 3.5 added ML-KEM, ML-DSA and SLH-DSA and hybrid TLS groups.
  - id: nist/openssl-pqc-since-3.5
    name: OpenSSL
    pqc_since: "3.5"
  # Go 1.24 added crypto/mlkem and enabled X25519MLKEM768 in crypto/tls.
  - id: nist/go-pqc-since-1.24
    name: Go
    pqc_since: "1.24"
```

In `pqc/policy.py`, add `import re` to the imports, change the pydantic import to include `field_validator`, and add above `class Policy`:

```python
_VERSION = re.compile(r"\d+(?:\.\d+)*")


def parse_version(text: str) -> Optional[tuple[int, ...]]:
    """Leading dotted number of a version string: '1.1.1t-r2' -> (1, 1, 1)."""
    match = _VERSION.match(text.strip())
    return tuple(int(part) for part in match.group(0).split(".")) if match else None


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
```

In `class Policy`, add the field after `rules`:

```python
    libraries: list[LibraryRule] = Field(default_factory=list)
```

and the method after `classify`:

```python
    def classify_library(self, name: str, version: str) -> tuple[str, str]:
        have = parse_version(version)
        for rule in self.libraries:
            if rule.name.casefold() == name.casefold() and have is not None:
                need = parse_version(rule.pqc_since)
                return ("no_pqc_support" if have < need else "pqc_ready"), rule.id
        return "unknown", f"{self.profile}/unmatched"
```

- [ ] **Step 5: Classify library drafts in the engine**

In `pqc/engine.py`, in `finalize`, replace:

```python
    risk, rule = policy.classify(
        crypto["algorithm"], crypto["function"], crypto.get("key_size")
    )
```

with:

```python
    library = draft.get("library")
    if library:
        risk, rule = policy.classify_library(library["name"], library["version"])
    else:
        risk, rule = policy.classify(
            crypto["algorithm"], crypto["function"], crypto.get("key_size")
        )
```

- [ ] **Step 6: Emit library components in the CBOM**

In `pqc/cbom.py`, in `_properties`, after the `pqc:key_size` lines add:

```python
    if finding.library:
        values["pqc:library"] = finding.library.name
```

Replace `_component` with:

```python
def _component(finding: Finding) -> dict:
    common = {
        "bom-ref": finding.id,
        "evidence": {"occurrences": [{"location": finding.asset.location}]},
        "properties": _properties(finding),
    }
    if finding.library:
        return {
            "type": "library",
            "name": finding.library.package,
            "version": finding.library.version,
            **common,
        }
    return {
        "type": "cryptographic-asset",
        "name": _name(finding),
        "cryptoProperties": _crypto_properties(finding),
        **common,
    }
```

- [ ] **Step 7: Run the whole suite**

Run: `uv run pytest -q`
Expected: all pass. If the CycloneDX validator rejects the library component, correct the field in `_component` to match the 1.6 schema and update the shape assertions to the corrected shape.

- [ ] **Step 8: Commit**

```bash
git add pqc policy schema tests lab/k8s/vendor/cert-manager.crds.yaml docs/superpowers/plans/2026-12-05-step2-k8s-ldap-graph.md
git commit -m "Add library findings, certificate fingerprints and library policy"
```

---

### Task 2: Kubernetes scope entries and declared exposure

**Files:**
- Modify: `pqc/engagement.py`, `pqc/engine.py`
- Test: `tests/test_engagement.py`, `tests/test_engine.py`

**Interfaces:**
- Produces:
  - `scope.kubernetes` entries validated as `{kubeconfig: str, context: str, namespaces: list[str]}`; `Engagement.targets("kubernetes")` returns them as plain dicts
  - `Engagement.exposure: dict[str, "internet" | "internal"]`
  - `Engagement.declared_exposure(location: str) -> Optional[str]` (longest matching prefix)
  - The engine sets `enrichment.exposure` from the declaration when the collector left it `unknown`, and appends `"engagement.yaml exposure"` to `enrichment.sources`

- [ ] **Step 1: Write the failing tests**

Append to `tests/test_engagement.py`:

```python
K8S = {"kubeconfig": "lab/k8s/out/readonly.kubeconfig", "context": "pqc-lab", "namespaces": ["shop"]}


def test_kubernetes_target_loads_and_is_returned_as_a_dict(tmp_path):
    eng = load_engagement(write(tmp_path, scope={"kubernetes": [K8S]}))
    assert eng.targets("kubernetes") == [K8S]
    eng.require_in_scope("kubernetes", dict(K8S))


@pytest.mark.parametrize(
    "change",
    [
        {"context": "minikube"},
        {"namespaces": ["shop", "kube-system"]},
        {"kubeconfig": "/home/me/.kube/config"},
    ],
)
def test_a_different_cluster_context_or_namespace_set_is_out_of_scope(tmp_path, change):
    eng = load_engagement(write(tmp_path, scope={"kubernetes": [K8S]}))
    with pytest.raises(ScopeError):
        eng.require_in_scope("kubernetes", {**K8S, **change})


@pytest.mark.parametrize(
    "entry,message",
    [
        ({"kubeconfig": "k", "context": "c"}, "namespaces"),
        ({"kubeconfig": "k", "context": "c", "namespaces": []}, "namespaces"),
        ({"context": "c", "namespaces": ["a"]}, "kubeconfig"),
        ({"kubeconfig": "k", "context": "", "namespaces": ["a"]}, "context"),
        ({"kubeconfig": "k", "context": "c", "namespaces": ["a"], "all_namespaces": True}, "all_namespaces"),
    ],
)
def test_invalid_kubernetes_target_is_rejected(tmp_path, entry, message):
    with pytest.raises(EngagementError, match=message):
        load_engagement(write(tmp_path, scope={"kubernetes": [entry]}))


def test_declared_exposure_uses_the_longest_matching_prefix(tmp_path):
    eng = load_engagement(
        write(
            tmp_path,
            exposure={
                "tls": "internal",
                "tls/localhost:8443": "internet",
            },
        )
    )
    assert eng.declared_exposure("tls/localhost:8443/key-exchange") == "internet"
    assert eng.declared_exposure("tls/localhost:8443") == "internet"
    assert eng.declared_exposure("tls/localhost:84430/key-exchange") == "internal"
    assert eng.declared_exposure("tls/other:1/cert/0") == "internal"
    assert eng.declared_exposure("ldap/localhost:1636/cert/0") is None


def test_exposure_defaults_to_empty_and_rejects_unknown_values(tmp_path):
    assert load_engagement(write(tmp_path)).exposure == {}
    with pytest.raises(EngagementError, match="exposure"):
        load_engagement(write(tmp_path, exposure={"tls/a:1": "public"}))
```

Append to `tests/test_engine.py`:

```python
def exposed_engagement(exposure):
    return Engagement.model_validate(
        {
            "name": "lab", "tier": "small", "policy_profile": "nist", "model_mode": "off",
            "scope": {"tls": ["a:1", "b:2"]}, "collectors": ["fake"], "exposure": exposure,
        }
    )


def test_declared_exposure_is_applied(policy, fake):
    fake()
    result = run(exposed_engagement({"tls/a:1": "internet"}), policy, now=NOW)
    by_name = {f.asset.name: f.enrichment for f in result.findings}
    assert by_name["a:1"].exposure == "internet"
    assert by_name["a:1"].sources == ["engagement.yaml exposure"]
    assert by_name["b:2"].exposure == "unknown"
    assert by_name["b:2"].sources == []


def test_exposure_set_by_a_collector_is_not_overridden(policy, fake):
    fake(
        make=lambda t: [
            draft(t, enrichment={"exposure": "internal", "sources": ["collector"]})
        ]
    )
    result = run(exposed_engagement({"tls": "internet"}), policy, now=NOW)
    assert {f.enrichment.exposure for f in result.findings} == {"internal"}
    assert all(f.enrichment.sources == ["collector"] for f in result.findings)
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `uv run pytest tests/test_engagement.py tests/test_engine.py -q`
Expected: the new tests fail (`exposure` is an unknown key, `declared_exposure` does not exist, Kubernetes entries are unvalidated dicts).

- [ ] **Step 3: Implement in the engagement model**

In `pqc/engagement.py`:

Add `Optional` to the typing import (`from typing import Literal, Optional`).

Add above `class Scope`:

```python
class KubernetesTarget(BaseModel):
    """One cluster, reached with one named context, limited to named namespaces."""

    model_config = ConfigDict(extra="forbid")

    kubeconfig: str = Field(min_length=1)
    context: str = Field(min_length=1)
    namespaces: list[str] = Field(min_length=1)
```

In `Scope`, replace `kubernetes: list[dict] = Field(default_factory=list)` with:

```python
    kubernetes: list[KubernetesTarget] = Field(default_factory=list)
```

In `Engagement`, add the field after `collectors`:

```python
    exposure: dict[str, Literal["internet", "internal"]] = Field(default_factory=dict)
```

Replace `targets` with:

```python
    def targets(self, kind: str) -> list:
        values = getattr(self.scope, kind, [])
        return [v.model_dump() if isinstance(v, BaseModel) else v for v in values]
```

Add after `path_in_scope`:

```python
    def declared_exposure(self, location: str) -> Optional[str]:
        """Exposure the engagement file declares for a location, longest prefix first."""
        best: Optional[str] = None
        for prefix in self.exposure:
            stem = prefix.rstrip("/")
            if (location == stem or location.startswith(stem + "/")) and (
                best is None or len(stem) > len(best.rstrip("/"))
            ):
                best = prefix
        return self.exposure[best] if best is not None else None
```

- [ ] **Step 4: Apply declared exposure in the engine**

In `pqc/engine.py`, in `run`, directly after the line `seen.add(finding.id)` add:

```python
                declared = engagement.declared_exposure(finding.asset.location)
                if declared and finding.enrichment.exposure == "unknown":
                    finding.enrichment.exposure = declared
                    finding.enrichment.sources.append("engagement.yaml exposure")
```

- [ ] **Step 5: Run the whole suite and commit**

Run: `uv run pytest -q`
Expected: all pass.

```bash
git add pqc/engagement.py pqc/engine.py tests/test_engagement.py tests/test_engine.py
git commit -m "Add Kubernetes scope entries and declared exposure"
```

---

### Task 3: Shared certificate parsing

**Files:**
- Create: `pqc/certs.py`, `tests/test_certs.py`
- Modify: `pqc/collectors/tls.py`, `tests/helpers.py`, `tests/test_tls_collector.py`

**Interfaces:**
- Produces:
  - `pqc.certs.pem_certificates(text: str) -> list[str]` (certificate blocks only)
  - `pqc.certs.certificate_draft(pem: str, *, location: str, name: str, environment: str, described_as: str, protocol: Optional[str] = None) -> dict`
  - `tls.parse_handshake(text, target, prefix="tls", environment="network") -> list[dict]`
  - `tls.probe(binary, target, timeout=10, starttls=None) -> str`
  - `tls.handshake_completed(text: str) -> bool`
  - `tests.helpers.make_cert_pem(kind="rsa", cn="unit.test", days=3650) -> str`

A certificate draft has asset type `tls_certificate`, `crypto.function` `signature`, and a `certificate` block including `fingerprint_sha256`. An unparseable block yields algorithm `unknown`, confidence `low` and no `certificate` block. Evidence reads `certificate <described_as>, not_after <date>`.

- [ ] **Step 1: Add the test helper**

Append to `tests/helpers.py`:

```python
def make_cert_pem(kind="rsa", cn="unit.test", days=3650):
    """A throwaway self-signed certificate, PEM encoded. The key is discarded."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.x509.oid import NameOID

    key = (
        rsa.generate_private_key(public_exponent=65537, key_size=2048)
        if kind == "rsa"
        else ec.generate_private_key(ec.SECP256R1())
    )
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=days))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()
```

- [ ] **Step 2: Write the failing tests**

`tests/test_certs.py`:

```python
import hashlib
import re
import ssl

from pqc.certs import certificate_draft, pem_certificates
from tests.helpers import make_cert_pem

FAKE_KEY = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n"


def draft(pem, **over):
    args = dict(location="x/cert/0", name="fallback", environment="network", described_as="0 of x")
    args.update(over)
    return certificate_draft(pem, **args)


def test_rsa_certificate():
    pem = make_cert_pem("rsa", cn="shop.lab")
    d = draft(pem)
    assert d["asset"] == {
        "type": "tls_certificate", "name": "CN=shop.lab",
        "environment": "network", "location": "x/cert/0",
    }
    assert d["crypto"] == {"function": "signature", "algorithm": "RSA", "key_size": 2048}
    assert d["certificate"]["subject"] == "CN=shop.lab"
    assert d["certificate"]["issuer"] == "CN=shop.lab"
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", d["certificate"]["not_after"])
    assert d["evidence"] == f"certificate 0 of x, not_after {d['certificate']['not_after']}"
    assert d["confidence"] == "high"


def test_fingerprint_is_sha256_of_the_der_encoding():
    pem = make_cert_pem()
    expected = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
    assert draft(pem)["certificate"]["fingerprint_sha256"] == expected


def test_ecdsa_certificate():
    d = draft(make_cert_pem("ec"))
    assert (d["crypto"]["algorithm"], d["crypto"]["key_size"]) == ("ECDSA", 256)


def test_protocol_is_recorded_only_when_given():
    assert "protocol" not in draft(make_cert_pem())["crypto"]
    assert draft(make_cert_pem(), protocol="TLS 1.3")["crypto"]["protocol"] == "TLS 1.3"


def test_unparseable_block_is_unknown_not_an_error():
    d = draft("-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydA==\n-----END CERTIFICATE-----")
    assert d["crypto"]["algorithm"] == "unknown"
    assert d["confidence"] == "low"
    assert d["asset"]["name"] == "fallback"
    assert "certificate" not in d
    assert d["evidence"] == "certificate 0 of x could not be parsed"


def test_only_certificate_blocks_are_extracted():
    one, two = make_cert_pem(cn="a"), make_cert_pem(cn="b")
    text = f"junk\n{one}{FAKE_KEY}{two}trailing"
    blocks = pem_certificates(text)
    assert len(blocks) == 2
    assert all("PRIVATE KEY" not in b for b in blocks)
    assert [draft(b)["certificate"]["subject"] for b in blocks] == ["CN=a", "CN=b"]


def test_no_blocks():
    assert pem_certificates("") == []
    assert pem_certificates(FAKE_KEY) == []


def test_draft_holds_no_pem_text():
    assert "BEGIN" not in repr(draft(make_cert_pem()))
```

Append to `tests/test_tls_collector.py`:

```python
def test_certificate_drafts_carry_a_fingerprint():
    drafts = by_location(
        tls.parse_handshake((FIXTURES / "classical.txt").read_text(), "localhost:8443")
    )
    fingerprint = drafts["tls/localhost:8443/cert/0"]["certificate"]["fingerprint_sha256"]
    assert len(fingerprint) == 64 and int(fingerprint, 16) >= 0


def test_location_prefix_and_environment_can_be_set():
    text = (FIXTURES / "classical.txt").read_text()
    drafts = tls.parse_handshake(text, "localhost:1636", prefix="ldap", environment="directory")
    assert {d["asset"]["location"] for d in drafts} == {
        "ldap/localhost:1636/key-exchange",
        "ldap/localhost:1636/cert/0",
    }
    assert {d["asset"]["environment"] for d in drafts} == {"directory"}


def test_handshake_completed():
    assert tls.handshake_completed((FIXTURES / "hybrid.txt").read_text())
    assert not tls.handshake_completed("New, (NONE), Cipher is (NONE)\n")
    assert not tls.handshake_completed("connect:errno=61\n")


def test_probe_adds_starttls_only_when_asked(monkeypatch):
    calls = []

    class Done:
        stdout = ""
        stderr = ""

    monkeypatch.setattr(tls.subprocess, "run", lambda argv, **k: calls.append(argv) or Done())
    tls.probe("openssl", "localhost:1389")
    tls.probe("openssl", "localhost:1389", starttls="ldap")
    assert "-starttls" not in calls[0]
    assert calls[1][calls[1].index("-starttls") + 1] == "ldap"
    assert calls[1][calls[1].index("-connect") + 1] == "localhost:1389"
```

- [ ] **Step 3: Run the tests to verify they fail**

Run: `uv run pytest tests/test_certs.py tests/test_tls_collector.py -q`
Expected: `ModuleNotFoundError: No module named 'pqc.certs'`.

- [ ] **Step 4: Create the certificate module**

`pqc/certs.py`:

```python
"""Certificate parsing shared by every collector that meets a certificate.

Certificates are public. Nothing here reads, returns or logs key material: only
CERTIFICATE blocks are extracted from text, and drafts never contain PEM.
"""
from __future__ import annotations

import re
from typing import Optional

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa

_PEM_CERTIFICATE = re.compile(
    r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S
)


def pem_certificates(text: str) -> list[str]:
    return _PEM_CERTIFICATE.findall(text)


def public_key_algorithm(cert: x509.Certificate) -> tuple[str, Optional[int]]:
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


def certificate_draft(
    pem: str,
    *,
    location: str,
    name: str,
    environment: str,
    described_as: str,
    protocol: Optional[str] = None,
) -> dict:
    asset = {
        "type": "tls_certificate", "name": name,
        "environment": environment, "location": location,
    }
    crypto: dict = {"function": "signature", "algorithm": "unknown"}
    if protocol:
        crypto["protocol"] = protocol
    try:
        cert = x509.load_pem_x509_certificate(pem.encode())
    except ValueError:
        return {
            "asset": asset,
            "crypto": crypto,
            "evidence": f"certificate {described_as} could not be parsed",
            "confidence": "low",
        }
    algorithm, key_size = public_key_algorithm(cert)
    subject = cert.subject.rfc4514_string()
    not_after = cert.not_valid_after_utc.date().isoformat()
    asset["name"] = subject or name
    crypto["algorithm"] = algorithm
    crypto["key_size"] = key_size
    return {
        "asset": asset,
        "crypto": crypto,
        "certificate": {
            "not_before": cert.not_valid_before_utc.date().isoformat(),
            "not_after": not_after,
            "issuer": cert.issuer.rfc4514_string(),
            "subject": subject,
            "fingerprint_sha256": cert.fingerprint(hashes.SHA256()).hex(),
        },
        "evidence": f"certificate {described_as}, not_after {not_after}",
        "confidence": "high" if algorithm != "unknown" else "low",
    }
```

- [ ] **Step 5: Make the TLS collector use it**

In `pqc/collectors/tls.py`:

- Remove the imports `from cryptography import x509`, `from cryptography.exceptions import UnsupportedAlgorithm` and `from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa`. Add `from pqc.certs import certificate_draft, pem_certificates`.
- Delete the `_PEM` pattern, the `_public_key` function and the `_certificate_draft` function.
- Replace `probe` with:

```python
def probe(binary: str, target: str, timeout: int = 10, starttls: Optional[str] = None) -> str:
    host = target.rsplit(":", 1)[0]
    argv = [
        binary, "s_client",
        "-connect", target,
        "-servername", host,
        "-groups", OFFERED_GROUPS,
        "-showcerts",
    ]
    if starttls:
        argv += ["-starttls", starttls]
    try:
        done = subprocess.run(argv, input="", capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise CollectorError(f"handshake with {target} timed out after {timeout}s") from None
    except OSError as exc:
        raise CollectorError(f"could not run {binary}: {exc}") from exc
    return done.stdout + "\n" + done.stderr


def handshake_completed(text: str) -> bool:
    return bool(_NEW.search(text))
```

- Replace `parse_handshake` with:

```python
def parse_handshake(
    text: str, target: str, prefix: str = "tls", environment: str = "network"
) -> list[dict]:
    new = _NEW.search(text)
    if not new:
        lines = [line for line in text.strip().splitlines() if line.strip()]
        errors = [line for line in lines if _FAILURE.search(line)]
        reason = (errors or lines or ["no output"])[0 if errors else -1][:200]
        raise CollectorError(f"TLS handshake with {target} did not complete: {reason}")
    protocol = new.group(1).replace("TLSv", "TLS ").replace("SSLv", "SSL ")
    cipher = new.group(2)
    algorithm, confidence = _key_exchange(text, protocol, cipher)
    drafts = [
        {
            "asset": {
                "type": "tls_endpoint", "name": target,
                "environment": environment, "location": f"{prefix}/{target}/key-exchange",
            },
            "crypto": {
                "function": "key_exchange", "algorithm": algorithm,
                "key_size": None, "protocol": protocol,
            },
            "evidence": f"negotiated key exchange {algorithm} with cipher {cipher} over {protocol}",
            "confidence": confidence,
        }
    ]
    for index, pem in enumerate(pem_certificates(text)):
        drafts.append(
            certificate_draft(
                pem,
                location=f"{prefix}/{target}/cert/{index}",
                name=target,
                environment=environment,
                described_as=f"{index} presented by {target}",
                protocol=protocol,
            )
        )
    return drafts
```

- [ ] **Step 6: Run the whole suite and commit**

Run: `uv run pytest -q`
Expected: all pass, including every step 1 TLS test unchanged.

```bash
git add pqc/certs.py pqc/collectors/tls.py tests/helpers.py tests/test_certs.py tests/test_tls_collector.py
git commit -m "Move certificate parsing to a shared module and record fingerprints"
```

---

### Task 4: Certificate files and Go toolchain in repos

**Files:**
- Modify: `pqc/collectors/code.py`, `tests/test_code_collector.py`
- Create: `lab/repos/directory-client/README.md`, `lab/repos/directory-client/client.py`

**Interfaces:**
- Consumes: `certificate_draft`, `pem_certificates` (Task 3); library drafts (Task 1)
- Produces:
  - `code.scan_certificate_files(repo: str) -> list[dict]`; location `repo/<dir>/<path>#cert-<n>`; each parsed certificate carries `relations: [{"type": "depends_on", "target": "fingerprint:<hex>"}]`
  - `code.scan_go_mod(repo: str) -> list[dict]`; location `repo/<dir>/<path>#go-toolchain`; a library draft for `Go`
  - `CodeCollector.collect` yields Semgrep drafts, then certificate-file drafts, then `go.mod` drafts

- [ ] **Step 1: Create the client repo**

`lab/repos/directory-client/README.md`:

```markdown
# directory-client

Binds to the lab directory over LDAPS and trusts only the server certificate
pinned in `trust/directory.pem`. The lab's `up.sh` exports that certificate
from the running directory container; it is public and git-ignored.
```

`lab/repos/directory-client/client.py`:

```python
"""Binds to the lab directory over LDAPS, trusting only the pinned server certificate."""
import ssl

LDAP_URL = "ldaps://localhost:1636"
PINNED_CERT = "trust/directory.pem"


def tls_context() -> ssl.SSLContext:
    context = ssl.create_default_context(cafile=PINNED_CERT)
    context.check_hostname = False
    return context
```

- [ ] **Step 2: Write the failing tests**

In `tests/test_code_collector.py`, add `from tests.helpers import make_cert_pem` to the imports, and in `test_real_semgrep_finds_every_seed_and_no_decoy` add this entry to the expected dict:

```python
        "repo/legacy/go.mod#go-toolchain": ("Go", None, "medium"),
```

Append to the file:

```python
FAKE_KEY = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n"


def test_certificate_file_becomes_a_finding_with_a_fingerprint_relation(tmp_path):
    repo = tmp_path / "client"
    (repo / "trust").mkdir(parents=True)
    (repo / "trust" / "directory.pem").write_text(make_cert_pem(cn="directory.lab"))
    (draft,) = code.scan_certificate_files(str(repo))
    assert draft["asset"]["location"] == "repo/client/trust/directory.pem#cert-0"
    assert draft["asset"]["environment"] == "code"
    assert draft["asset"]["name"] == "CN=directory.lab"
    assert (draft["crypto"]["algorithm"], draft["crypto"]["key_size"]) == ("RSA", 2048)
    fingerprint = draft["certificate"]["fingerprint_sha256"]
    assert draft["relations"] == [{"type": "depends_on", "target": f"fingerprint:{fingerprint}"}]


def test_a_key_in_the_same_file_is_never_read_into_a_draft(tmp_path):
    repo = tmp_path / "client"
    repo.mkdir()
    (repo / "bundle.pem").write_text(FAKE_KEY + make_cert_pem() + FAKE_KEY)
    drafts = code.scan_certificate_files(str(repo))
    assert len(drafts) == 1
    assert "PRIVATE KEY" not in repr(drafts)
    assert "MIIEvQ" not in repr(drafts)


def test_key_only_file_yields_nothing(tmp_path):
    repo = tmp_path / "client"
    repo.mkdir()
    (repo / "server.pem").write_text(FAKE_KEY)
    assert code.scan_certificate_files(str(repo)) == []


def test_several_certificates_in_one_file_are_numbered(tmp_path):
    repo = tmp_path / "client"
    repo.mkdir()
    (repo / "chain.crt").write_text(make_cert_pem(cn="leaf") + make_cert_pem("ec", cn="root"))
    drafts = code.scan_certificate_files(str(repo))
    assert [d["asset"]["location"] for d in drafts] == [
        "repo/client/chain.crt#cert-0",
        "repo/client/chain.crt#cert-1",
    ]
    assert [d["crypto"]["algorithm"] for d in drafts] == ["RSA", "ECDSA"]


def test_certificate_scan_skips_git_dir_other_suffixes_symlinks_and_huge_files(tmp_path):
    repo = tmp_path / "client"
    (repo / ".git").mkdir(parents=True)
    pem = make_cert_pem()
    (repo / ".git" / "x.pem").write_text(pem)
    (repo / "notes.txt").write_text(pem)
    outside = tmp_path / "outside.pem"
    outside.write_text(pem)
    (repo / "link.pem").symlink_to(outside)
    (repo / "huge.pem").write_text(pem + "#" * 1_100_000)
    assert code.scan_certificate_files(str(repo)) == []


def test_unparseable_certificate_file_is_reported_as_unknown(tmp_path):
    repo = tmp_path / "client"
    repo.mkdir()
    (repo / "bad.pem").write_text(
        "-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydA==\n-----END CERTIFICATE-----\n"
    )
    (draft,) = code.scan_certificate_files(str(repo))
    assert draft["crypto"]["algorithm"] == "unknown"
    assert "relations" not in draft


def test_go_mod_toolchain_becomes_a_library_draft(tmp_path):
    repo = tmp_path / "legacy"
    (repo / "tools").mkdir(parents=True)
    (repo / "go.mod").write_text("module example.com/legacy\n\ngo 1.22\n")
    (repo / "tools" / "go.mod").write_text("module example.com/tools\n\ngo 1.24.3\n")
    drafts = code.scan_go_mod(str(repo))
    assert [d["asset"]["location"] for d in drafts] == [
        "repo/legacy/go.mod#go-toolchain",
        "repo/legacy/tools/go.mod#go-toolchain",
    ]
    first = drafts[0]
    assert first["asset"]["type"] == "library"
    assert first["crypto"] == {"function": "library", "algorithm": "Go"}
    assert first["library"] == {"name": "Go", "version": "1.22", "package": "go"}
    assert first["confidence"] == "medium"
    assert "go 1.22" in first["evidence"]
    assert drafts[1]["library"]["version"] == "1.24.3"


def test_go_mod_without_a_go_directive_yields_nothing(tmp_path):
    repo = tmp_path / "legacy"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/legacy\n")
    assert code.scan_go_mod(str(repo)) == []
```

- [ ] **Step 3: Run the tests to verify they fail**

Run: `uv run pytest tests/test_code_collector.py -q`
Expected: `AttributeError: module 'pqc.collectors.code' has no attribute 'scan_certificate_files'`, and the real-Semgrep seed test fails on the missing `go.mod` finding.

- [ ] **Step 4: Implement the scans**

In `pqc/collectors/code.py`:

Add the import `from pqc.certs import certificate_draft, pem_certificates`.

Add these constants next to `SOURCE_SUFFIXES`:

```python
CERTIFICATE_SUFFIXES = {".pem", ".crt", ".cer"}
MAX_CERTIFICATE_FILE_BYTES = 1_000_000
SKIP_DIRECTORIES = {".git", "node_modules"}
_GO_DIRECTIVE = re.compile(r"^go\s+(\d+\.\d+(?:\.\d+)?)\s*$", re.M)
```

Add these functions above `class CodeCollector`:

```python
def _repo_files(repo_root: Path) -> list[Path]:
    """Regular files in the repo, in a stable order. Symlinks are not followed."""
    found = []
    for directory, subdirs, files in os.walk(repo_root):
        subdirs[:] = sorted(d for d in subdirs if d not in SKIP_DIRECTORIES)
        for name in sorted(files):
            path = Path(directory) / name
            if not path.is_symlink():
                found.append(path)
    return found


def _relative(repo_root: Path, path: Path) -> str:
    return f"repo/{repo_root.name}/{path.relative_to(repo_root).as_posix()}"


def scan_certificate_files(repo: str) -> list[dict]:
    """Certificates checked into a repo: pinned server certificates, trust stores.

    Only CERTIFICATE blocks are parsed. A private key in the same file is never
    read into a draft.
    """
    repo_root = Path(repo).resolve()
    drafts = []
    for path in _repo_files(repo_root):
        if path.suffix.lower() not in CERTIFICATE_SUFFIXES:
            continue
        try:
            if path.stat().st_size > MAX_CERTIFICATE_FILE_BYTES:
                continue
            text = path.read_text(errors="replace")
        except OSError:
            continue
        where = _relative(repo_root, path)
        for index, pem in enumerate(pem_certificates(text)):
            draft = certificate_draft(
                pem,
                location=f"{where}#cert-{index}",
                name=path.name,
                environment="code",
                described_as=f"{index} in {where}",
            )
            fingerprint = draft.get("certificate", {}).get("fingerprint_sha256")
            if fingerprint:
                # Whatever presents this same certificate is what this file trusts.
                draft["relations"] = [
                    {"type": "depends_on", "target": f"fingerprint:{fingerprint}"}
                ]
            drafts.append(draft)
    return drafts


def scan_go_mod(repo: str) -> list[dict]:
    """The Go version each module declares. Go gained PQC in its standard library
    at a known release, so the declared version says whether PQC is available."""
    repo_root = Path(repo).resolve()
    drafts = []
    for path in _repo_files(repo_root):
        if path.name != "go.mod":
            continue
        try:
            match = _GO_DIRECTIVE.search(path.read_text(errors="replace"))
        except OSError:
            continue
        if not match:
            continue
        version = match.group(1)
        where = _relative(repo_root, path)
        drafts.append(
            {
                "asset": {
                    "type": "library", "name": f"Go {version}",
                    "environment": "code", "location": f"{where}#go-toolchain",
                },
                "crypto": {"function": "library", "algorithm": "Go"},
                "library": {"name": "Go", "version": version, "package": "go"},
                "evidence": (
                    f"{where} declares go {version} "
                    "(minimum language version; the build toolchain may be newer)"
                ),
                "confidence": "medium",
            }
        )
    return drafts
```

In `CodeCollector.collect`, after the line `yield from parse_semgrep(output, str(target))` add:

```python
            yield from scan_certificate_files(str(target))
            yield from scan_go_mod(str(target))
```

- [ ] **Step 5: Run the whole suite and commit**

Run: `uv run pytest -q`
Expected: all pass.

```bash
git add pqc/collectors/code.py tests/test_code_collector.py lab/repos/directory-client
git commit -m "Find certificate files and the Go toolchain version in repos"
```

---

### Task 5: LDAP lab target and collector

**Files:**
- Create: `lab/ldap/Dockerfile`, `lab/ldap/entrypoint.sh`, `pqc/collectors/ldap.py`, `tests/test_ldap_collector.py`
- Modify: `lab/docker-compose.yml`, `lab/up.sh`, `pqc/collectors/__init__.py`

**Interfaces:**
- Consumes: `tls.find_openssl`, `tls.probe`, `tls.handshake_completed`, `tls.parse_handshake` (Task 3)
- Produces: `pqc.collectors.ldap.LdapCollector` registered as `"ldap"`, `scope_kind = "ldap"`; locations `ldap/<host:port>/key-exchange` and `ldap/<host:port>/cert/<n>`; evidence ends with `(LDAPS)` or `(StartTLS)`

Lab directory: OpenLDAP 2.6 on Alpine, RSA-2048 certificate valid 10 years, LDAPS on host port 1636, StartTLS on 1389. It runs on OpenSSL 3.5, so it negotiates hybrid key exchange by default; the seeded finding is the RSA certificate.

- [ ] **Step 1: Create the directory container**

`lab/ldap/Dockerfile`:

```dockerfile
FROM alpine:3.22
RUN apk add --no-cache openldap openldap-back-mdb openssl
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
EXPOSE 1389 1636
ENTRYPOINT ["/entrypoint.sh"]
```

`lab/ldap/entrypoint.sh`:

```sh
#!/bin/sh
# Generates a throwaway key and self-signed certificate inside the container,
# then serves LDAP with StartTLS on 1389 and LDAPS on 1636.
set -eu
mkdir -p /tmp/ldap/data /tmp/ldap/tls
openssl req -x509 -newkey rsa:2048 -nodes -keyout /tmp/ldap/tls/key.pem \
  -out /tmp/ldap/tls/cert.pem -days 3650 -subj "/CN=directory.lab"
cat > /tmp/ldap/slapd.conf <<EOF
include /etc/openldap/schema/core.schema
pidfile /tmp/ldap/slapd.pid
modulepath /usr/lib/openldap
moduleload back_mdb.so
TLSCertificateFile /tmp/ldap/tls/cert.pem
TLSCertificateKeyFile /tmp/ldap/tls/key.pem
TLSCACertificateFile /tmp/ldap/tls/cert.pem
database mdb
suffix "dc=lab"
rootdn "cn=admin,dc=lab"
rootpw labonly
directory /tmp/ldap/data
EOF
exec slapd -f /tmp/ldap/slapd.conf -h "ldap://0.0.0.0:1389 ldaps://0.0.0.0:1636" -d 0
```

Run: `chmod +x lab/ldap/entrypoint.sh`

In `lab/docker-compose.yml`, add this service after `tls-hybrid`:

```yaml

  ldap:
    build: ./ldap
    ports:
      - "127.0.0.1:1389:1389"
      - "127.0.0.1:1636:1636"
    healthcheck:
      test: ["CMD-SHELL", "echo | openssl s_client -connect localhost:1636 >/dev/null 2>&1"]
      interval: 2s
      timeout: 5s
      retries: 15
```

Replace `lab/up.sh` with:

```sh
#!/bin/sh
set -eu
here="$(dirname "$0")"
"$here/compose.sh" up -d --build --wait

# The client repo pins the directory's server certificate (public, git-ignored).
mkdir -p "$here/repos/directory-client/trust"
"$here/compose.sh" exec -T ldap cat /tmp/ldap/tls/cert.pem \
  > "$here/repos/directory-client/trust/directory.pem"

"$here/compose.sh" ps
```

- [ ] **Step 2: Start it and confirm both ports by hand**

Run: `lab/up.sh && O=$(uv run python -c "from pqc.collectors import tls; print(tls.find_openssl())") && $O s_client -connect localhost:1636 </dev/null 2>&1 | grep -E "^(New,|subject=)" && $O s_client -connect localhost:1389 -starttls ldap </dev/null 2>&1 | grep -E "^(New,|subject=)" && grep -c "BEGIN CERTIFICATE" lab/repos/directory-client/trust/directory.pem && git status --short lab/repos/directory-client`

Expected: `subject=CN=directory.lab` and `New, TLSv1.3, Cipher is ...` twice; the pinned file contains `1` certificate; `git status` lists `README.md` and `client.py` only (or nothing once committed), never `trust/directory.pem`.

- [ ] **Step 3: Write the failing tests**

`tests/test_ldap_collector.py`:

```python
from pathlib import Path

import pytest

from pqc.collectors import ldap, tls
from pqc.collectors.base import CollectorError
from pqc.engagement import Engagement, ScopeError

HANDSHAKE = Path("tests/fixtures/tls/classical.txt").read_text()
NO_TLS = "CONNECTED(00000003)\nNew, (NONE), Cipher is (NONE)\n"


def engagement(targets):
    return Engagement.model_validate(
        {
            "name": "lab", "tier": "small", "policy_profile": "nist",
            "model_mode": "off", "scope": {"ldap": targets}, "collectors": ["ldap"],
        }
    )


@pytest.fixture
def probes(monkeypatch):
    calls = []

    def install(responses):
        def fake_probe(binary, target, timeout=10, starttls=None):
            calls.append((target, starttls))
            return responses[starttls]

        monkeypatch.setattr(tls, "find_openssl", lambda: "openssl")
        monkeypatch.setattr(tls, "probe", fake_probe)
        return calls

    return install


def test_ldaps_is_tried_first_and_used_when_it_works(probes):
    calls = probes({None: HANDSHAKE, "ldap": HANDSHAKE})
    drafts = list(ldap.LdapCollector().collect(["localhost:1636"], engagement(["localhost:1636"])))
    assert calls == [("localhost:1636", None)]
    assert {d["asset"]["location"] for d in drafts} == {
        "ldap/localhost:1636/key-exchange",
        "ldap/localhost:1636/cert/0",
    }
    assert {d["asset"]["environment"] for d in drafts} == {"directory"}
    assert all(d["evidence"].endswith("(LDAPS)") for d in drafts)


def test_falls_back_to_starttls(probes):
    calls = probes({None: NO_TLS, "ldap": HANDSHAKE})
    drafts = list(ldap.LdapCollector().collect(["localhost:1389"], engagement(["localhost:1389"])))
    assert calls == [("localhost:1389", None), ("localhost:1389", "ldap")]
    assert len(drafts) == 2
    assert all(d["evidence"].endswith("(StartTLS)") for d in drafts)


def test_falls_back_to_starttls_when_the_ldaps_probe_times_out(monkeypatch):
    calls = []

    def fake_probe(binary, target, timeout=10, starttls=None):
        calls.append(starttls)
        if starttls is None:
            raise CollectorError(f"handshake with {target} timed out after 10s")
        return HANDSHAKE

    monkeypatch.setattr(tls, "find_openssl", lambda: "openssl")
    monkeypatch.setattr(tls, "probe", fake_probe)
    drafts = list(ldap.LdapCollector().collect(["localhost:1389"], engagement(["localhost:1389"])))
    assert calls == [None, "ldap"]
    assert len(drafts) == 2


def test_neither_mode_working_fails_that_target_readably(probes):
    probes({None: "connect:errno=61\n", "ldap": "connect:errno=61\n"})
    with pytest.raises(CollectorError, match="localhost:1389.*LDAPS.*StartTLS"):
        list(ldap.LdapCollector().collect(["localhost:1389"], engagement(["localhost:1389"])))


def test_out_of_scope_target_is_refused_before_any_probe(probes):
    calls = probes({None: HANDSHAKE, "ldap": HANDSHAKE})
    with pytest.raises(ScopeError):
        list(ldap.LdapCollector().collect(["dc.example.com:636"], engagement(["localhost:1636"])))
    assert calls == []


@pytest.mark.lab
def test_lab_directory_over_both_ports():
    eng = engagement(["localhost:1636", "localhost:1389"])
    drafts = list(ldap.LdapCollector().collect(["localhost:1636", "localhost:1389"], eng))
    certs = {d["asset"]["location"]: d for d in drafts if d["asset"]["type"] == "tls_certificate"}
    assert set(certs) == {"ldap/localhost:1636/cert/0", "ldap/localhost:1389/cert/0"}
    assert {(d["crypto"]["algorithm"], d["crypto"]["key_size"]) for d in certs.values()} == {("RSA", 2048)}
    assert certs["ldap/localhost:1636/cert/0"]["evidence"].endswith("(LDAPS)")
    assert certs["ldap/localhost:1389/cert/0"]["evidence"].endswith("(StartTLS)")
    fingerprints = {d["certificate"]["fingerprint_sha256"] for d in certs.values()}
    assert len(fingerprints) == 1
```

- [ ] **Step 4: Run the tests to verify they fail**

Run: `uv run pytest tests/test_ldap_collector.py -q`
Expected: `ImportError: cannot import name 'ldap' from 'pqc.collectors'`.

- [ ] **Step 5: Implement the collector**

`pqc/collectors/ldap.py`:

```python
"""LDAP collector: the TLS in front of a directory.

Tries LDAPS (TLS from the first byte), then StartTLS on a plain LDAP port. It
performs a handshake only; it never binds to or queries the directory.
"""
from __future__ import annotations

from typing import Iterable

from pqc.collectors import tls
from pqc.collectors.base import CollectorError, register
from pqc.engagement import Engagement


class LdapCollector:
    name = "ldap"
    scope_kind = "ldap"

    def collect(self, targets: list, engagement: Engagement) -> Iterable[dict]:
        for target in targets:
            engagement.require_in_scope("ldap", target)
        binary = tls.find_openssl()
        for target in targets:
            target = str(target)
            mode = "LDAPS"
            try:
                text = tls.probe(binary, target)
            except CollectorError:
                text = ""  # a plain LDAP port may not answer a TLS hello at all
            if not tls.handshake_completed(text):
                mode = "StartTLS"
                text = tls.probe(binary, target, starttls="ldap")
            if not tls.handshake_completed(text):
                raise CollectorError(
                    f"{target} did not complete a TLS handshake as LDAPS or with StartTLS"
                )
            for draft in tls.parse_handshake(text, target, prefix="ldap", environment="directory"):
                draft["evidence"] = f"{draft['evidence']} ({mode})"
                yield draft


register(LdapCollector())
```

Replace `pqc/collectors/__init__.py` with:

```python
"""Importing this package registers the built-in collectors."""
from pqc.collectors import code, ldap, tls  # noqa: F401
```

- [ ] **Step 6: Run the tests to verify they pass**

Run: `uv run pytest -q && uv run pytest tests/test_ldap_collector.py -m lab -q`
Expected: all pass, including the lab test against both ports.

- [ ] **Step 7: Commit**

```bash
git add lab/ldap lab/docker-compose.yml lab/up.sh pqc/collectors tests/test_ldap_collector.py
git commit -m "Add lab directory and LDAP collector"
```

---

### Task 6: Kubernetes lab target

**Files:**
- Create: `lab/k8s/Dockerfile`, `lab/k8s/seed.sh`, `lab/k8s/manifests.yaml`
- Modify: `lab/docker-compose.yml`, `lab/up.sh`, `.gitignore`, `lab/k8s/vendor/cert-manager.crds.yaml` (already present, added to git in Task 1)

**Interfaces:**
- Produces: after `lab/up.sh`, a file `lab/k8s/out/readonly.kubeconfig` with one context `pqc-lab` whose credential can only read. The cluster holds:

| Object | Seeded cryptography |
| --- | --- |
| Secret `shop/shop-tls` (type TLS) | RSA-2048 leaf certificate, valid 10 years, signed by the lab CA |
| Secret `cert-manager/lab-ca-keypair` (type TLS) | RSA-2048 CA certificate, valid 10 years |
| `ClusterIssuer/lab-ca` | CA issuer backed by `lab-ca-keypair` |
| `Certificate shop/shop-tls` | Requests RSA-2048 from `lab-ca` into secret `shop-tls` |
| `Ingress shop/shop` | TLS with secret `shop-tls` |
| `Pod shop/legacy-app` | Image `alpine:3.14`, which carries OpenSSL 1.1.1 |
| Service-account issuer | k3s default RSA-2048 signing key |

No test code in this task: it is infrastructure, verified by the commands in Step 4 and exercised by Task 7's lab test.

- [ ] **Step 1: Write the manifests and the seed image**

`lab/k8s/manifests.yaml`:

```yaml
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata: {name: lab-ca}
spec: {ca: {secretName: lab-ca-keypair}}
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: {name: shop-tls, namespace: shop}
spec:
  secretName: shop-tls
  commonName: shop.lab
  dnsNames: [shop.lab]
  privateKey: {algorithm: RSA, size: 2048}
  issuerRef: {name: lab-ca, kind: ClusterIssuer}
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {name: shop, namespace: shop}
spec:
  tls: [{hosts: [shop.lab], secretName: shop-tls}]
  rules:
    - host: shop.lab
      http: {paths: [{path: /, pathType: Prefix, backend: {service: {name: shop, port: {number: 80}}}}]}
---
apiVersion: v1
kind: Pod
metadata: {name: legacy-app, namespace: shop}
spec:
  containers: [{name: app, image: "alpine:3.14", command: ["sleep", "infinity"]}]
---
# The credential the collector uses: read-only, and only what discovery needs.
apiVersion: v1
kind: ServiceAccount
metadata: {name: pqc-discovery, namespace: pqc-system}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: pqc-discovery-readonly}
rules:
  - apiGroups: [""]
    resources: [secrets, pods]
    verbs: [get, list]
  - apiGroups: [networking.k8s.io]
    resources: [ingresses]
    verbs: [get, list]
  - apiGroups: [cert-manager.io]
    resources: [certificates, issuers, clusterissuers]
    verbs: [get, list]
  - nonResourceURLs: [/openid/v1/jwks]
    verbs: [get]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: pqc-discovery-readonly}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: pqc-discovery-readonly}
subjects: [{kind: ServiceAccount, name: pqc-discovery, namespace: pqc-system}]
```

`lab/k8s/seed.sh`:

```sh
#!/bin/sh
# Seeds the lab cluster from inside the lab network, then prints a read-only
# kubeconfig for the collector on stdout. Everything else goes to stderr.
# Keys are generated here, loaded into the cluster and deleted; none leave
# this container.
set -eu
exec 3>&1 1>&2

sed 's#https://127.0.0.1:6443#https://k3s:6443#' /shared/kubeconfig.yaml > /tmp/admin.yaml
export KUBECONFIG=/tmp/admin.yaml

kubectl apply -f /seed/cert-manager.crds.yaml
kubectl wait --for=condition=Established --timeout=60s \
  crd/certificates.cert-manager.io crd/clusterissuers.cert-manager.io crd/issuers.cert-manager.io

for ns in shop cert-manager pqc-system; do
  kubectl create namespace "$ns" --dry-run=client -o yaml | kubectl apply -f -
done

mkdir -p /tmp/pki
cd /tmp/pki
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 3650 -subj "/CN=lab-ca"
openssl req -newkey rsa:2048 -nodes -keyout leaf.key -out leaf.csr -subj "/CN=shop.lab"
openssl x509 -req -in leaf.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out leaf.crt -days 3650
kubectl -n shop create secret tls shop-tls --cert leaf.crt --key leaf.key \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl -n cert-manager create secret tls lab-ca-keypair --cert ca.crt --key ca.key \
  --dry-run=client -o yaml | kubectl apply -f -
cd /
rm -rf /tmp/pki

kubectl apply -f /seed/manifests.yaml

TOKEN=$(kubectl -n pqc-system create token pqc-discovery --duration=24h)
CA=$(kubectl config view --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}')

cat >&3 <<EOF
apiVersion: v1
kind: Config
clusters:
  - name: pqc-lab
    cluster:
      server: https://127.0.0.1:16443
      certificate-authority-data: $CA
users:
  - name: pqc-discovery
    user:
      token: $TOKEN
contexts:
  - name: pqc-lab
    context: {cluster: pqc-lab, user: pqc-discovery}
current-context: pqc-lab
EOF
```

`lab/k8s/Dockerfile`:

```dockerfile
FROM alpine:3.22
RUN apk add --no-cache kubectl openssl
COPY vendor/cert-manager.crds.yaml manifests.yaml seed.sh /seed/
RUN chmod +x /seed/seed.sh
ENTRYPOINT ["/seed/seed.sh"]
```

- [ ] **Step 2: Add the cluster to the lab**

In `lab/docker-compose.yml`, add these services after `ldap`, and the `volumes` key at the end of the file:

```yaml

  # Single-node Kubernetes. The admin kubeconfig stays on the shared volume,
  # which only the seed container mounts.
  k3s:
    image: rancher/k3s:v1.33.5-k3s1
    command:
      - server
      - --disable=traefik,metrics-server,servicelb,local-storage
      - --tls-san=127.0.0.1
      - --tls-san=k3s
    privileged: true
    environment:
      K3S_KUBECONFIG_OUTPUT: /shared/kubeconfig.yaml
      K3S_KUBECONFIG_MODE: "644"
      KUBECONFIG: /shared/kubeconfig.yaml   # so the health check's kubectl finds it
    volumes:
      - k3s-shared:/shared
    ports:
      - "127.0.0.1:16443:6443"
    healthcheck:
      test: ["CMD", "kubectl", "get", "--raw", "/readyz"]
      interval: 3s
      timeout: 5s
      retries: 40

  # Run once by lab/up.sh; not started by `up`.
  k8s-seed:
    build: ./k8s
    profiles: ["seed"]
    volumes:
      - k3s-shared:/shared:ro

volumes:
  k3s-shared: {}
```

Append to `.gitignore`:

```
lab/k8s/out/
```

Replace `lab/up.sh` with:

```sh
#!/bin/sh
set -eu
here="$(dirname "$0")"
"$here/compose.sh" up -d --build --wait

# The client repo pins the directory's server certificate (public, git-ignored).
mkdir -p "$here/repos/directory-client/trust"
"$here/compose.sh" exec -T ldap cat /tmp/ldap/tls/cert.pem \
  > "$here/repos/directory-client/trust/directory.pem"

# Seed the cluster and write the collector's read-only kubeconfig (git-ignored).
mkdir -p "$here/k8s/out"
"$here/compose.sh" --profile seed build k8s-seed
umask 077
"$here/compose.sh" --profile seed run --rm -T k8s-seed > "$here/k8s/out/readonly.kubeconfig"

"$here/compose.sh" ps
```

Run: `chmod +x lab/k8s/seed.sh`

- [ ] **Step 3: Start the lab**

Run: `lab/up.sh 2>&1 | tail -12 && head -3 lab/k8s/out/readonly.kubeconfig && ls -l lab/k8s/out/readonly.kubeconfig`
Expected: five containers running (`tls-classical`, `tls-hybrid`, `ldap`, `k3s` healthy; the seed has exited), the kubeconfig begins `apiVersion: v1` / `kind: Config`, and its mode is `-rw-------`.

If the kubeconfig file contains anything before `apiVersion` (Compose progress text on stdout), stop and fix the capture so that only the seed's file descriptor 3 output lands in the file; do not post-process the file with `grep`.

- [ ] **Step 4: Verify what the read-only credential can and cannot do**

```bash
R="--kubeconfig lab/k8s/out/readonly.kubeconfig --context pqc-lab"
kubectl $R -n shop get secrets --field-selector type=kubernetes.io/tls -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.data.tls\.crt}{"\n"}{end}' | cut -c1-40
kubectl $R -n shop get certificates.cert-manager.io -o jsonpath='{range .items[*]}{.metadata.name} {.spec.privateKey.algorithm} {.spec.privateKey.size} {.spec.issuerRef.kind}/{.spec.issuerRef.name}{"\n"}{end}'
kubectl $R get clusterissuers.cert-manager.io -o jsonpath='{range .items[*]}{.metadata.name} {.spec}{"\n"}{end}'
kubectl $R -n shop get pods -o jsonpath='{range .items[*]}{.metadata.name} {.spec.containers[*].image}{"\n"}{end}'
kubectl $R get --raw /openid/v1/jwks | cut -c1-60
kubectl $R -n shop delete pod legacy-app; kubectl $R get nodes
```

(Run this block with `bash`, since it relies on word splitting of `$R`.)

Expected, in order:

```
shop-tls	LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t
shop-tls RSA 2048 ClusterIssuer/lab-ca
lab-ca {"ca":{"secretName":"lab-ca-keypair"}}
legacy-app alpine:3.14
{"keys":[{"use":"sig","kty":"RSA","kid":"...
Error from server (Forbidden): pods "legacy-app" is forbidden ...
Error from server (Forbidden): nodes is forbidden ...
```

Then confirm nothing secret is tracked: `git status --short lab/` must not list `lab/k8s/out/` or any `.pem` or `.key` file.

- [ ] **Step 5: Commit**

```bash
git add lab/k8s/Dockerfile lab/k8s/seed.sh lab/k8s/manifests.yaml lab/docker-compose.yml lab/up.sh .gitignore
git commit -m "Add lab Kubernetes cluster with a read-only collector credential"
```

---

### Task 7: Kubernetes collector

**Files:**
- Create: `pqc/collectors/k8s.py`, `tests/test_k8s_collector.py`
- Modify: `pqc/collectors/__init__.py`

**Interfaces:**
- Consumes: `certificate_draft`, `pem_certificates` (Task 3); library drafts (Task 1); Kubernetes targets (Task 2)
- Produces: `pqc.collectors.k8s.K8sCollector` registered as `"k8s"`, `scope_kind = "kubernetes"`. Pure functions, each returning draft lists:
  - `secret_drafts(context, namespace, text)` — `text` is `name<TAB>base64(tls.crt)` per line
  - `link_ingresses(drafts, context, namespace, ingresses)` — adds `protects` relations in place
  - `certificate_config_drafts(context, namespace, certificates)`
  - `issuer_drafts(context, namespace, issuers, certs_by_location)` — `namespace=None` for `ClusterIssuer`
  - `jwks_drafts(context, jwks)`
  - `pod_images(context, namespace, pods) -> dict[str, list[str]]` — image → pod locations
  - `library_drafts(image, sbom, pod_locations)`
  - `kubectl(target, args, namespace=None) -> str` (raises `KubectlError`, a `CollectorError`)
  - `run_syft(image) -> dict`

Locations:

| Finding | Location |
| --- | --- |
| Certificate in a TLS secret | `k8s/<context>/ns/<ns>/secret/<name>/cert/<n>` |
| cert-manager `Certificate` | `k8s/<context>/ns/<ns>/certificate/<name>` |
| `Issuer` / `ClusterIssuer` | `k8s/<context>/ns/<ns>/issuer/<name>` / `k8s/<context>/clusterissuer/<name>` |
| Service-account signing key | `k8s/<context>/service-account-issuer/key/<n>` |
| Library in an image | `image/<image ref>/library/<package>` |
| Pod (relation target only) | `k8s/<context>/ns/<ns>/pod/<name>` |
| Ingress (relation target only) | `k8s/<context>/ns/<ns>/ingress/<name>` |

- [ ] **Step 1: Write the failing tests**

`tests/test_k8s_collector.py`:

```python
import base64
import json
from pathlib import Path

import pytest

from pqc.collectors import k8s
from pqc.collectors.base import CollectorError
from pqc.engagement import Engagement, ScopeError
from tests.helpers import make_cert_pem

CTX = "pqc-lab"
FAKE_KEY = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n"


def b64(text):
    return base64.b64encode(text.encode()).decode()


def secret_line(name, *pems):
    return f"{name}\t{b64(''.join(pems))}\n"


# ---- secrets

def test_tls_secret_certificates_become_findings():
    text = secret_line("shop-tls", make_cert_pem(cn="shop.lab"), make_cert_pem("ec", cn="lab-ca"))
    drafts = k8s.secret_drafts(CTX, "shop", text)
    assert [d["asset"]["location"] for d in drafts] == [
        "k8s/pqc-lab/ns/shop/secret/shop-tls/cert/0",
        "k8s/pqc-lab/ns/shop/secret/shop-tls/cert/1",
    ]
    assert drafts[0]["asset"]["environment"] == "kubernetes"
    assert (drafts[0]["crypto"]["algorithm"], drafts[0]["crypto"]["key_size"]) == ("RSA", 2048)
    assert drafts[1]["crypto"]["algorithm"] == "ECDSA"
    assert "secret shop/shop-tls" in drafts[0]["evidence"]


def test_key_material_in_secret_data_never_reaches_a_draft():
    text = secret_line("shop-tls", FAKE_KEY, make_cert_pem())
    drafts = k8s.secret_drafts(CTX, "shop", text)
    assert len(drafts) == 1
    assert "PRIVATE KEY" not in repr(drafts)
    assert "MIIEvQ" not in repr(drafts)


def test_bad_or_empty_secret_data_is_skipped_with_a_warning(caplog):
    text = "empty\t\nbroken\t!!!not-base64!!!\n" + secret_line("ok", make_cert_pem())
    with caplog.at_level("WARNING", logger="pqc.collector"):
        drafts = k8s.secret_drafts(CTX, "shop", text)
    assert [d["asset"]["location"] for d in drafts] == ["k8s/pqc-lab/ns/shop/secret/ok/cert/0"]
    assert "broken" in caplog.text


def test_ingress_adds_a_protects_relation_to_its_secret():
    drafts = k8s.secret_drafts(
        CTX, "shop", secret_line("shop-tls", make_cert_pem()) + secret_line("other", make_cert_pem())
    )
    ingresses = {
        "items": [
            {"metadata": {"name": "shop"}, "spec": {"tls": [{"secretName": "shop-tls"}]}},
            {"metadata": {"name": "plain"}, "spec": {}},
        ]
    }
    k8s.link_ingresses(drafts, CTX, "shop", ingresses)
    by_loc = {d["asset"]["location"]: d for d in drafts}
    assert by_loc["k8s/pqc-lab/ns/shop/secret/shop-tls/cert/0"]["relations"] == [
        {"type": "protects", "target": "k8s/pqc-lab/ns/shop/ingress/shop"}
    ]
    assert "relations" not in by_loc["k8s/pqc-lab/ns/shop/secret/other/cert/0"]
    assert all("enrichment" not in d for d in drafts)


# ---- cert-manager

def certificate(name="shop-tls", private_key=None, issuer_kind="ClusterIssuer"):
    spec = {"secretName": name, "issuerRef": {"name": "lab-ca", "kind": issuer_kind}}
    if private_key is not None:
        spec["privateKey"] = private_key
    return {"metadata": {"name": name}, "spec": spec}


def test_certificate_config_with_explicit_key():
    (draft,) = k8s.certificate_config_drafts(
        CTX, "shop", {"items": [certificate(private_key={"algorithm": "RSA", "size": 2048})]}
    )
    assert draft["asset"] == {
        "type": "certificate_config", "name": "shop/shop-tls",
        "environment": "kubernetes", "location": "k8s/pqc-lab/ns/shop/certificate/shop-tls",
    }
    assert draft["crypto"] == {"function": "signature", "algorithm": "RSA", "key_size": 2048}
    assert draft["confidence"] == "high"
    assert draft["relations"] == [
        {"type": "depends_on", "target": "k8s/pqc-lab/clusterissuer/lab-ca"},
        {"type": "uses", "target": "k8s/pqc-lab/ns/shop/secret/shop-tls/cert/0"},
    ]


@pytest.mark.parametrize(
    "private_key,algorithm,key_size,confidence",
    [
        (None, "RSA", 2048, "medium"),
        ({}, "RSA", 2048, "medium"),
        ({"algorithm": "ECDSA"}, "ECDSA", 256, "high"),
        ({"algorithm": "ECDSA", "size": 384}, "ECDSA", 384, "high"),
        ({"algorithm": "Ed25519"}, "Ed25519", None, "high"),
        ({"algorithm": "RSA", "size": 4096}, "RSA", 4096, "high"),
    ],
)
def test_certificate_config_defaults(private_key, algorithm, key_size, confidence):
    (draft,) = k8s.certificate_config_drafts(CTX, "shop", {"items": [certificate(private_key=private_key)]})
    assert (draft["crypto"]["algorithm"], draft["crypto"]["key_size"]) == (algorithm, key_size)
    assert draft["confidence"] == confidence
    if confidence == "medium":
        assert "default" in draft["evidence"]


def test_certificate_config_with_namespaced_issuer():
    (draft,) = k8s.certificate_config_drafts(CTX, "shop", {"items": [certificate(issuer_kind="Issuer")]})
    assert draft["relations"][0]["target"] == "k8s/pqc-lab/ns/shop/issuer/lab-ca"


def ca_cert_draft(namespace="cert-manager"):
    (draft,) = k8s.secret_drafts(CTX, namespace, secret_line("lab-ca-keypair", make_cert_pem(cn="lab-ca")))
    return {draft["asset"]["location"]: draft}


def test_cluster_issuer_backed_by_a_ca_secret_takes_the_ca_algorithm():
    issuers = {"items": [{"metadata": {"name": "lab-ca"}, "spec": {"ca": {"secretName": "lab-ca-keypair"}}}]}
    (draft,) = k8s.issuer_drafts(CTX, None, issuers, ca_cert_draft())
    assert draft["asset"]["type"] == "issuer"
    assert draft["asset"]["location"] == "k8s/pqc-lab/clusterissuer/lab-ca"
    assert draft["crypto"] == {"function": "signature", "algorithm": "RSA", "key_size": 2048}
    assert draft["confidence"] == "high"
    assert draft["relations"] == [
        {"type": "uses", "target": "k8s/pqc-lab/ns/cert-manager/secret/lab-ca-keypair/cert/0"}
    ]


def test_namespaced_issuer_looks_for_its_secret_in_its_own_namespace():
    issuers = {"items": [{"metadata": {"name": "team-ca"}, "spec": {"ca": {"secretName": "lab-ca-keypair"}}}]}
    (draft,) = k8s.issuer_drafts(CTX, "shop", issuers, ca_cert_draft("shop"))
    assert draft["asset"]["location"] == "k8s/pqc-lab/ns/shop/issuer/team-ca"
    assert draft["crypto"]["algorithm"] == "RSA"


@pytest.mark.parametrize(
    "spec,kind",
    [
        ({"acme": {"server": "https://acme.example"}}, "acme"),
        ({"selfSigned": {}}, "selfSigned"),
        ({"vault": {}}, "vault"),
        ({"ca": {"secretName": "not-in-scope"}}, "ca"),
        ({}, "unknown"),
    ],
)
def test_issuer_whose_signing_key_is_not_visible_is_unknown(spec, kind):
    issuers = {"items": [{"metadata": {"name": "x"}, "spec": spec}]}
    (draft,) = k8s.issuer_drafts(CTX, None, issuers, {})
    assert draft["crypto"] == {"function": "signature", "algorithm": "unknown"}
    assert draft["confidence"] == "low"
    assert kind in draft["evidence"]
    assert "relations" not in draft


# ---- signing key

def b64url(number, length):
    return base64.urlsafe_b64encode(number.to_bytes(length, "big")).rstrip(b"=").decode()


def test_jwks_keys():
    jwks = {
        "keys": [
            {"kty": "RSA", "alg": "RS256", "kid": "a", "n": b64url((1 << 2047) + 12345, 256), "e": "AQAB"},
            {"kty": "EC", "alg": "ES384", "kid": "b", "crv": "P-384", "x": "eA", "y": "eQ"},
            {"kty": "OKP", "kid": "c", "crv": "Ed25519", "x": "eA"},
        ]
    }
    drafts = k8s.jwks_drafts(CTX, jwks)
    assert [d["asset"]["location"] for d in drafts] == [
        "k8s/pqc-lab/service-account-issuer/key/0",
        "k8s/pqc-lab/service-account-issuer/key/1",
        "k8s/pqc-lab/service-account-issuer/key/2",
    ]
    assert [(d["crypto"]["algorithm"], d["crypto"]["key_size"]) for d in drafts] == [
        ("RSA", 2048), ("ECDSA", 384), ("Ed25519", None),
    ]
    assert all(d["asset"]["type"] == "key" and d["crypto"]["function"] == "signature" for d in drafts)
    assert jwks["keys"][0]["n"] not in repr(drafts)


def test_jwks_with_no_keys_or_malformed_key():
    assert k8s.jwks_drafts(CTX, {}) == []
    (draft,) = k8s.jwks_drafts(CTX, {"keys": [{"kty": "RSA", "n": "***"}]})
    assert draft["crypto"]["algorithm"] == "RSA"
    assert draft["crypto"]["key_size"] is None
    assert draft["confidence"] == "low"


# ---- images

def test_pod_images():
    pods = {
        "items": [
            {"metadata": {"name": "legacy-app"},
             "spec": {"containers": [{"image": "alpine:3.14"}], "initContainers": [{"image": "busybox:1.36"}]}},
            {"metadata": {"name": "other"}, "spec": {"containers": [{"image": "alpine:3.14"}]}},
        ]
    }
    assert k8s.pod_images(CTX, "shop", pods) == {
        "alpine:3.14": ["k8s/pqc-lab/ns/shop/pod/legacy-app", "k8s/pqc-lab/ns/shop/pod/other"],
        "busybox:1.36": ["k8s/pqc-lab/ns/shop/pod/legacy-app"],
    }


SBOM = {
    "artifacts": [
        {"name": "libcrypto1.1", "version": "1.1.1t-r2", "type": "apk"},
        {"name": "libssl1.1", "version": "1.1.1t-r2", "type": "apk"},
        {"name": "musl", "version": "1.2.2-r4", "type": "apk"},
        {"name": "ssl_client", "version": "1.33.1-r8", "type": "apk"},
        {"name": "openssl", "version": "3.5.1-r0", "type": "apk"},
    ]
}


def test_library_drafts_for_known_crypto_packages_only():
    drafts = k8s.library_drafts("alpine:3.14", SBOM, ["k8s/pqc-lab/ns/shop/pod/legacy-app"])
    assert [d["asset"]["location"] for d in drafts] == [
        "image/alpine:3.14/library/libcrypto1.1",
        "image/alpine:3.14/library/libssl1.1",
        "image/alpine:3.14/library/openssl",
    ]
    first = drafts[0]
    assert first["asset"]["type"] == "library"
    assert first["asset"]["name"] == "libcrypto1.1 1.1.1t-r2"
    assert first["crypto"] == {"function": "library", "algorithm": "OpenSSL"}
    assert first["library"] == {"name": "OpenSSL", "version": "1.1.1t-r2", "package": "libcrypto1.1"}
    assert first["relations"] == [{"type": "runs_in", "target": "k8s/pqc-lab/ns/shop/pod/legacy-app"}]
    assert "alpine:3.14" in first["evidence"]


def test_library_drafts_with_empty_or_odd_sbom():
    assert k8s.library_drafts("x", {}, []) == []
    assert k8s.library_drafts("x", {"artifacts": [{"name": "openssl"}]}, []) == []


# ---- kubectl wrapper

TARGET = {"kubeconfig": "", "context": CTX, "namespaces": ["shop"]}


@pytest.fixture
def target(tmp_path):
    config = tmp_path / "readonly.kubeconfig"
    config.write_text("apiVersion: v1\n")
    return {**TARGET, "kubeconfig": str(config)}


def test_kubectl_always_names_the_kubeconfig_and_context(target, monkeypatch):
    seen = {}

    class Done:
        returncode = 0
        stdout = "ok"
        stderr = ""

    def fake_run(argv, **kwargs):
        seen["argv"] = argv
        seen["env"] = kwargs.get("env")
        return Done()

    monkeypatch.setattr(k8s.shutil, "which", lambda name: "/usr/bin/kubectl")
    monkeypatch.setattr(k8s.subprocess, "run", fake_run)
    assert k8s.kubectl(target, ["get", "pods", "-o", "json"], "shop") == "ok"
    argv = seen["argv"]
    assert argv[0] == "/usr/bin/kubectl"
    assert f"--kubeconfig={Path(target['kubeconfig']).resolve()}" in argv
    assert "--context=pqc-lab" in argv
    assert "--namespace=shop" in argv
    assert argv[-4:] == ["get", "pods", "-o", "json"]
    assert argv.index("--context=pqc-lab") < argv.index("get")


def test_kubectl_only_reads(target, monkeypatch):
    monkeypatch.setattr(k8s.shutil, "which", lambda name: "/usr/bin/kubectl")
    for verb in ["delete", "apply", "create", "patch", "exec", "edit"]:
        with pytest.raises(CollectorError, match="read"):
            k8s.kubectl(target, [verb, "pod", "x"])


def test_missing_kubeconfig_is_a_readable_error(monkeypatch):
    monkeypatch.setattr(k8s.shutil, "which", lambda name: "/usr/bin/kubectl")
    with pytest.raises(CollectorError, match="not found"):
        k8s.kubectl({**TARGET, "kubeconfig": "/nowhere/readonly.kubeconfig"}, ["get", "pods"])


def test_missing_kubectl_is_a_readable_error(target, monkeypatch):
    monkeypatch.setattr(k8s.shutil, "which", lambda name: None)
    with pytest.raises(CollectorError, match="kubectl"):
        k8s.kubectl(target, ["get", "pods"])


def test_kubectl_failure_carries_the_reason(target, monkeypatch):
    class Done:
        returncode = 1
        stdout = ""
        stderr = "error: You must be logged in to the server (Unauthorized)\n"

    monkeypatch.setattr(k8s.shutil, "which", lambda name: "/usr/bin/kubectl")
    monkeypatch.setattr(k8s.subprocess, "run", lambda *a, **k: Done())
    with pytest.raises(k8s.KubectlError, match="Unauthorized"):
        k8s.kubectl(target, ["get", "pods"])


def test_kubectl_timeout_is_a_readable_error(target, monkeypatch):
    def boom(*a, **k):
        raise k8s.subprocess.TimeoutExpired(cmd="kubectl", timeout=1)

    monkeypatch.setattr(k8s.shutil, "which", lambda name: "/usr/bin/kubectl")
    monkeypatch.setattr(k8s.subprocess, "run", boom)
    with pytest.raises(CollectorError, match="timed out"):
        k8s.kubectl(target, ["get", "pods"])


# ---- the collector end to end, with kubectl and syft replaced

def engagement(target):
    return Engagement.model_validate(
        {
            "name": "lab", "tier": "small", "policy_profile": "nist", "model_mode": "off",
            "scope": {"kubernetes": [target]}, "collectors": ["k8s"],
        }
    )


class FakeCluster:
    """Answers the kubectl calls the collector makes."""

    def __init__(self, cert_manager=True):
        self.cert_manager = cert_manager
        self.calls = []
        self.leaf = make_cert_pem(cn="shop.lab")
        self.ca = make_cert_pem(cn="lab-ca")

    def __call__(self, target, args, namespace=None):
        self.calls.append((namespace, args))
        resource = args[1]
        if args[:2] == ["get", "--raw"]:
            return json.dumps({"keys": [{"kty": "RSA", "alg": "RS256", "n": b64url(1 << 2047, 256), "e": "AQAB"}]})
        if resource == "secrets":
            return {"shop": secret_line("shop-tls", self.leaf),
                    "cert-manager": secret_line("lab-ca-keypair", self.ca)}[namespace]
        if resource.endswith("cert-manager.io") and not self.cert_manager:
            raise k8s.KubectlError(f"error: the server doesn't have a resource type \"{resource.split('.')[0]}\"")
        if resource == "certificates.cert-manager.io":
            items = [certificate(private_key={"algorithm": "RSA", "size": 2048})] if namespace == "shop" else []
            return json.dumps({"items": items})
        if resource == "issuers.cert-manager.io":
            return json.dumps({"items": []})
        if resource == "clusterissuers.cert-manager.io":
            return json.dumps({"items": [{"metadata": {"name": "lab-ca"}, "spec": {"ca": {"secretName": "lab-ca-keypair"}}}]})
        if resource == "ingresses.networking.k8s.io":
            items = [{"metadata": {"name": "shop"}, "spec": {"tls": [{"secretName": "shop-tls"}]}}] if namespace == "shop" else []
            return json.dumps({"items": items})
        if resource == "pods":
            items = [{"metadata": {"name": "legacy-app"}, "spec": {"containers": [{"image": "alpine:3.14"}]}}] if namespace == "shop" else []
            return json.dumps({"items": items})
        raise AssertionError(f"unexpected kubectl call {args}")


def collect(monkeypatch, target, cluster, syft=lambda image: SBOM):
    monkeypatch.setattr(k8s, "kubectl", cluster)
    monkeypatch.setattr(k8s, "run_syft", syft)
    scoped = {**target, "namespaces": ["shop", "cert-manager"]}
    return list(k8s.K8sCollector().collect([scoped], engagement(scoped)))


def test_collector_reports_every_kind_of_finding(monkeypatch, target):
    cluster = FakeCluster()
    drafts = collect(monkeypatch, target, cluster)
    assert sorted(d["asset"]["location"] for d in drafts) == sorted([
        "k8s/pqc-lab/ns/shop/secret/shop-tls/cert/0",
        "k8s/pqc-lab/ns/cert-manager/secret/lab-ca-keypair/cert/0",
        "k8s/pqc-lab/ns/shop/certificate/shop-tls",
        "k8s/pqc-lab/clusterissuer/lab-ca",
        "k8s/pqc-lab/service-account-issuer/key/0",
        "image/alpine:3.14/library/libcrypto1.1",
        "image/alpine:3.14/library/libssl1.1",
        "image/alpine:3.14/library/openssl",
    ])
    by_loc = {d["asset"]["location"]: d for d in drafts}
    assert by_loc["k8s/pqc-lab/clusterissuer/lab-ca"]["crypto"]["algorithm"] == "RSA"
    assert by_loc["k8s/pqc-lab/ns/shop/secret/shop-tls/cert/0"]["relations"] == [
        {"type": "protects", "target": "k8s/pqc-lab/ns/shop/ingress/shop"}
    ]


def test_collector_only_looks_in_scoped_namespaces(monkeypatch, target):
    cluster = FakeCluster()
    collect(monkeypatch, target, cluster)
    assert {ns for ns, _ in cluster.calls} == {"shop", "cert-manager", None}
    cluster_wide = [args for ns, args in cluster.calls if ns is None]
    assert all(
        args[:2] == ["get", "--raw"] or args[1] == "clusterissuers.cert-manager.io"
        for args in cluster_wide
    )
    assert not any("-A" in args or "--all-namespaces" in args for _, args in cluster.calls)


def test_secret_query_asks_for_the_certificate_field_only(monkeypatch, target):
    cluster = FakeCluster()
    collect(monkeypatch, target, cluster)
    secret_calls = [args for _, args in cluster.calls if args[1] == "secrets"]
    assert secret_calls
    for args in secret_calls:
        joined = " ".join(args)
        assert "tls\\.crt" in joined
        assert "tls.key" not in joined and "tls\\.key" not in joined
        assert any(arg.startswith("jsonpath=") for arg in args)
        assert "json" not in args and "yaml" not in args


def test_cluster_without_cert_manager_still_reports_the_rest(monkeypatch, target):
    drafts = collect(monkeypatch, target, FakeCluster(cert_manager=False))
    locations = {d["asset"]["location"] for d in drafts}
    assert "k8s/pqc-lab/ns/shop/secret/shop-tls/cert/0" in locations
    assert "k8s/pqc-lab/service-account-issuer/key/0" in locations
    assert "image/alpine:3.14/library/libcrypto1.1" in locations
    assert not any("certificate/" in loc or "issuer/" in loc for loc in locations if "service-account" not in loc)


def test_image_that_cannot_be_examined_is_a_note_not_a_failure(monkeypatch, target, caplog):
    def no_syft(image):
        raise CollectorError("neither syft nor docker found")

    with caplog.at_level("WARNING", logger="pqc.collector"):
        drafts = collect(monkeypatch, target, FakeCluster(), syft=no_syft)
    assert "alpine:3.14" in caplog.text
    assert len(drafts) == 5
    assert not any(d["asset"]["type"] == "library" for d in drafts)


def test_odd_image_reference_is_never_passed_to_syft(monkeypatch, target, caplog):
    cluster = FakeCluster()
    original = cluster.__call__

    def with_odd_image(tgt, args, namespace=None):
        if args[1] == "pods" and namespace == "shop":
            return json.dumps({"items": [{"metadata": {"name": "p"}, "spec": {"containers": [{"image": "--output=/etc/x"}]}}]})
        return original(tgt, args, namespace)

    seen = []
    with caplog.at_level("WARNING", logger="pqc.collector"):
        collect(monkeypatch, target, with_odd_image, syft=lambda image: seen.append(image) or SBOM)
    assert seen == []
    assert "--output=/etc/x" in caplog.text


def test_auth_failure_fails_the_surface(monkeypatch, target):
    def unauthorized(tgt, args, namespace=None):
        raise k8s.KubectlError("error: You must be logged in to the server (Unauthorized)")

    with pytest.raises(CollectorError, match="Unauthorized"):
        collect(monkeypatch, target, unauthorized)


def test_out_of_scope_cluster_is_refused(monkeypatch, target):
    cluster = FakeCluster()
    monkeypatch.setattr(k8s, "kubectl", cluster)
    other = {**target, "context": "minikube"}
    with pytest.raises(ScopeError):
        list(k8s.K8sCollector().collect([other], engagement(target)))
    assert cluster.calls == []


def test_run_syft_prefers_the_binary_and_falls_back_to_docker(monkeypatch):
    calls = []

    class Done:
        returncode = 0
        stdout = "{}"
        stderr = ""

    monkeypatch.setattr(k8s.subprocess, "run", lambda argv, **k: calls.append(argv) or Done())
    monkeypatch.setattr(k8s.shutil, "which", lambda name: f"/bin/{name}")
    k8s.run_syft("alpine:3.14")
    monkeypatch.setattr(k8s.shutil, "which", lambda name: "/bin/docker" if name == "docker" else None)
    k8s.run_syft("alpine:3.14")
    assert calls[0][:2] == ["/bin/syft", "alpine:3.14"]
    assert calls[1][:4] == ["/bin/docker", "run", "--rm", k8s.SYFT_IMAGE]
    assert "alpine:3.14" in calls[1]
    monkeypatch.setattr(k8s.shutil, "which", lambda name: None)
    with pytest.raises(CollectorError, match="syft"):
        k8s.run_syft("alpine:3.14")


@pytest.mark.lab
def test_lab_cluster():
    target = {
        "kubeconfig": "lab/k8s/out/readonly.kubeconfig",
        "context": "pqc-lab",
        "namespaces": ["shop", "cert-manager"],
    }
    drafts = list(k8s.K8sCollector().collect([target], engagement(target)))
    found = {
        d["asset"]["location"]: (d["crypto"]["algorithm"], d["crypto"].get("key_size"))
        for d in drafts
    }
    assert found == {
        "k8s/pqc-lab/ns/shop/secret/shop-tls/cert/0": ("RSA", 2048),
        "k8s/pqc-lab/ns/cert-manager/secret/lab-ca-keypair/cert/0": ("RSA", 2048),
        "k8s/pqc-lab/ns/shop/certificate/shop-tls": ("RSA", 2048),
        "k8s/pqc-lab/clusterissuer/lab-ca": ("RSA", 2048),
        "k8s/pqc-lab/service-account-issuer/key/0": ("RSA", 2048),
        "image/alpine:3.14/library/libcrypto1.1": ("OpenSSL", None),
        "image/alpine:3.14/library/libssl1.1": ("OpenSSL", None),
    }
    assert "PRIVATE KEY" not in repr(drafts)
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `uv run pytest tests/test_k8s_collector.py -q`
Expected: `ImportError: cannot import name 'k8s' from 'pqc.collectors'`.

- [ ] **Step 3: Implement the collector**

`pqc/collectors/k8s.py`:

```python
"""Kubernetes collector.

Reads, with an explicit kubeconfig and context and only in the namespaces the
engagement names:

- certificates in TLS secrets (the certificate field only; see SECRET_JSONPATH)
- cert-manager Certificate, Issuer and ClusterIssuer objects, when installed
- the service-account signing key, from the cluster's public JWKS endpoint
- crypto libraries in the images pods run, from a Syft SBOM

It issues read verbs only and never uses the machine's current context.
"""
from __future__ import annotations

import base64
import binascii
import json
import logging
import re
import shutil
import subprocess
from pathlib import Path
from typing import Iterable, Optional

from pqc.certs import certificate_draft, pem_certificates
from pqc.collectors.base import CollectorError, register
from pqc.engagement import Engagement

log = logging.getLogger("pqc.collector")

KUBECTL_TIMEOUT_SECONDS = 30
SYFT_TIMEOUT_SECONDS = 300
SYFT_IMAGE = "anchore/syft:v1.57.2"
READ_VERBS = {"get"}
# cert-manager keeps the secrets of cluster-scoped issuers in this namespace
# unless it was installed with a different --cluster-resource-namespace.
CLUSTER_ISSUER_NAMESPACE = "cert-manager"
# Prints only each secret's name and certificate. tls.key is never requested
# from kubectl's output, so private keys do not enter this process.
SECRET_JSONPATH = r'{range .items[*]}{.metadata.name}{"\t"}{.data.tls\.crt}{"\n"}{end}'
ISSUER_KINDS = ("ca", "selfSigned", "acme", "vault", "venafi")
LIBRARY_PACKAGES = [
    ("OpenSSL", re.compile(r"openssl|openssl-libs|libssl[\w.\-]*|libcrypto[\w.\-]*")),
]
_IMAGE_REFERENCE = re.compile(r"[A-Za-z0-9][\w./:@\-]*")
_EC_BITS = {"P-256": 256, "P-384": 384, "P-521": 521}
_DEFAULT_KEY_SIZE = {"RSA": 2048, "ECDSA": 256}


class KubectlError(CollectorError):
    pass


def kubectl(target: dict, args: list[str], namespace: Optional[str] = None) -> str:
    if not args or args[0] not in READ_VERBS:
        raise CollectorError(f"refusing kubectl {args[:1]}: the collector only issues read verbs")
    binary = shutil.which("kubectl")
    if not binary:
        raise CollectorError("kubectl not found on PATH")
    config = Path(target["kubeconfig"])
    if not config.is_file():
        raise CollectorError(f"kubeconfig {config} not found (for the lab, run lab/up.sh)")
    argv = [
        binary,
        f"--kubeconfig={config.resolve()}",
        f"--context={target['context']}",
        f"--request-timeout={KUBECTL_TIMEOUT_SECONDS}s",
    ]
    if namespace:
        argv.append(f"--namespace={namespace}")
    try:
        done = subprocess.run(
            argv + args, capture_output=True, text=True, timeout=KUBECTL_TIMEOUT_SECONDS + 10
        )
    except subprocess.TimeoutExpired:
        raise CollectorError(
            f"kubectl {' '.join(args[:2])} timed out after {KUBECTL_TIMEOUT_SECONDS}s"
        ) from None
    if done.returncode != 0:
        lines = (done.stderr or "").strip().splitlines()
        raise KubectlError(lines[-1][:300] if lines else f"kubectl exited {done.returncode}")
    return done.stdout


def _json(text: str) -> dict:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise CollectorError(f"kubectl did not return JSON: {exc}") from exc
    return data if isinstance(data, dict) else {}


def _items(data: dict) -> list[dict]:
    return data.get("items") or []


def secret_drafts(context: str, namespace: str, text: str) -> list[dict]:
    drafts = []
    for line in text.splitlines():
        name, _, encoded = line.partition("\t")
        if not name or not encoded.strip():
            continue
        try:
            decoded = base64.b64decode(encoded.strip(), validate=True).decode("ascii", "replace")
        except (binascii.Error, ValueError):
            log.warning("secret %s/%s: certificate data could not be decoded", namespace, name)
            continue
        base = f"k8s/{context}/ns/{namespace}/secret/{name}"
        for index, pem in enumerate(pem_certificates(decoded)):
            drafts.append(
                certificate_draft(
                    pem,
                    location=f"{base}/cert/{index}",
                    name=f"{namespace}/{name}",
                    environment="kubernetes",
                    described_as=f"{index} in secret {namespace}/{name}",
                )
            )
    return drafts


def link_ingresses(drafts: list[dict], context: str, namespace: str, ingresses: dict) -> None:
    """Record which Ingress each secret's certificates protect."""
    for ingress in _items(ingresses):
        name = ingress["metadata"]["name"]
        for entry in ingress.get("spec", {}).get("tls") or []:
            secret = entry.get("secretName")
            if not secret:
                continue
            prefix = f"k8s/{context}/ns/{namespace}/secret/{secret}/cert/"
            for draft in drafts:
                if draft["asset"]["location"].startswith(prefix):
                    draft.setdefault("relations", []).append(
                        {"type": "protects", "target": f"k8s/{context}/ns/{namespace}/ingress/{name}"}
                    )


def _issuer_location(context: str, namespace: Optional[str], name: str) -> str:
    if namespace is None:
        return f"k8s/{context}/clusterissuer/{name}"
    return f"k8s/{context}/ns/{namespace}/issuer/{name}"


def certificate_config_drafts(context: str, namespace: str, certificates: dict) -> list[dict]:
    """What cert-manager is asked to issue: the key type of every future renewal."""
    drafts = []
    for item in _items(certificates):
        name = item["metadata"]["name"]
        spec = item.get("spec", {})
        private_key = spec.get("privateKey") or {}
        explicit = "algorithm" in private_key
        algorithm = private_key.get("algorithm", "RSA")
        key_size = private_key.get("size", _DEFAULT_KEY_SIZE.get(algorithm))
        relations = []
        issuer = spec.get("issuerRef") or {}
        if issuer.get("name"):
            issuer_namespace = None if issuer.get("kind") == "ClusterIssuer" else namespace
            relations.append(
                {"type": "depends_on",
                 "target": _issuer_location(context, issuer_namespace, issuer["name"])}
            )
        if spec.get("secretName"):
            relations.append(
                {"type": "uses",
                 "target": f"k8s/{context}/ns/{namespace}/secret/{spec['secretName']}/cert/0"}
            )
        evidence = f"cert-manager Certificate {namespace}/{name} requests {algorithm}"
        if key_size:
            evidence += f" {key_size}"
        if not explicit:
            evidence += " (cert-manager default; spec.privateKey.algorithm is not set)"
        draft = {
            "asset": {
                "type": "certificate_config", "name": f"{namespace}/{name}",
                "environment": "kubernetes",
                "location": f"k8s/{context}/ns/{namespace}/certificate/{name}",
            },
            "crypto": {"function": "signature", "algorithm": algorithm, "key_size": key_size},
            "evidence": evidence,
            "confidence": "high" if explicit else "medium",
        }
        if relations:
            draft["relations"] = relations
        drafts.append(draft)
    return drafts


def issuer_drafts(
    context: str, namespace: Optional[str], issuers: dict, certs_by_location: dict[str, dict]
) -> list[dict]:
    """An issuer signs with its CA key. That key is visible only for CA issuers
    whose secret is in a scoped namespace; otherwise the algorithm is unknown."""
    drafts = []
    for item in _items(issuers):
        name = item["metadata"]["name"]
        spec = item.get("spec") or {}
        kind = next((k for k in ISSUER_KINDS if k in spec), "unknown")
        label = "ClusterIssuer" if namespace is None else f"Issuer {namespace}/"
        asset = {
            "type": "issuer",
            "name": name if namespace is None else f"{namespace}/{name}",
            "environment": "kubernetes",
            "location": _issuer_location(context, namespace, name),
        }
        ca_location = None
        if kind == "ca" and spec["ca"].get("secretName"):
            secret_namespace = namespace or CLUSTER_ISSUER_NAMESPACE
            ca_location = (
                f"k8s/{context}/ns/{secret_namespace}/secret/{spec['ca']['secretName']}/cert/0"
            )
        ca = certs_by_location.get(ca_location) if ca_location else None
        if ca and ca["crypto"]["algorithm"] != "unknown":
            drafts.append(
                {
                    "asset": asset,
                    "crypto": {
                        "function": "signature",
                        "algorithm": ca["crypto"]["algorithm"],
                        "key_size": ca["crypto"].get("key_size"),
                    },
                    "relations": [{"type": "uses", "target": ca_location}],
                    "evidence": (
                        f"{label}{name} is a ca issuer signing with the certificate in "
                        f"secret {secret_namespace}/{spec['ca']['secretName']}"
                    ),
                    "confidence": "high",
                }
            )
        else:
            drafts.append(
                {
                    "asset": asset,
                    "crypto": {"function": "signature", "algorithm": "unknown"},
                    "evidence": (
                        f"{label}{name} is a {kind} issuer; its signing algorithm is not "
                        "visible from the scoped namespaces"
                    ),
                    "confidence": "low",
                }
            )
    return drafts


def _rsa_bits(modulus: str) -> Optional[int]:
    try:
        raw = base64.urlsafe_b64decode(modulus + "=" * (-len(modulus) % 4))
    except (binascii.Error, ValueError):
        return None
    bits = int.from_bytes(raw, "big").bit_length()
    return bits or None


def jwks_drafts(context: str, jwks: dict) -> list[dict]:
    """The key that signs service-account tokens, from the public JWKS document."""
    drafts = []
    for index, key in enumerate(jwks.get("keys") or []):
        kty = key.get("kty")
        if kty == "RSA":
            algorithm, key_size = "RSA", _rsa_bits(str(key.get("n", "")))
        elif kty == "EC":
            algorithm, key_size = "ECDSA", _EC_BITS.get(key.get("crv"))
        elif kty == "OKP":
            algorithm, key_size = str(key.get("crv", "unknown")), None
        else:
            algorithm, key_size = "unknown", None
        known = algorithm != "unknown" and not (kty == "RSA" and key_size is None)
        drafts.append(
            {
                "asset": {
                    "type": "key", "name": "service-account-signing-key",
                    "environment": "kubernetes",
                    "location": f"k8s/{context}/service-account-issuer/key/{index}",
                },
                "crypto": {"function": "signature", "algorithm": algorithm, "key_size": key_size},
                "evidence": (
                    f"public JWKS key {index} of the service-account issuer, "
                    f"alg {key.get('alg', 'not stated')}"
                ),
                "confidence": "high" if known else "low",
            }
        )
    return drafts


def pod_images(context: str, namespace: str, pods: dict) -> dict[str, list[str]]:
    images: dict[str, list[str]] = {}
    for pod in _items(pods):
        location = f"k8s/{context}/ns/{namespace}/pod/{pod['metadata']['name']}"
        spec = pod.get("spec") or {}
        for container in (spec.get("initContainers") or []) + (spec.get("containers") or []):
            image = container.get("image")
            if image and location not in images.setdefault(image, []):
                images[image].append(location)
    return images


def library_drafts(image: str, sbom: dict, pod_locations: list[str]) -> list[dict]:
    drafts = []
    seen: set[str] = set()
    for artifact in sbom.get("artifacts") or []:
        package, version = artifact.get("name"), artifact.get("version")
        if not package or not version or package in seen:
            continue
        library = next((n for n, pattern in LIBRARY_PACKAGES if pattern.fullmatch(package)), None)
        if not library:
            continue
        seen.add(package)
        draft = {
            "asset": {
                "type": "library", "name": f"{package} {version}",
                "environment": "kubernetes",
                "location": f"image/{image}/library/{package}",
            },
            "crypto": {"function": "library", "algorithm": library},
            "library": {"name": library, "version": version, "package": package},
            "evidence": f"image {image} contains {package} {version} (Syft SBOM)",
            "confidence": "high",
        }
        if pod_locations:
            draft["relations"] = [{"type": "runs_in", "target": pod} for pod in pod_locations]
        drafts.append(draft)
    return sorted(drafts, key=lambda d: d["asset"]["location"])


def run_syft(image: str) -> dict:
    syft, docker = shutil.which("syft"), shutil.which("docker")
    if syft:
        argv = [syft, image, "-q", "-o", "syft-json"]
    elif docker:
        argv = [docker, "run", "--rm", SYFT_IMAGE, image, "-q", "-o", "syft-json"]
    else:
        raise CollectorError("neither syft nor docker found; images cannot be examined")
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=SYFT_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        raise CollectorError(f"syft timed out after {SYFT_TIMEOUT_SECONDS}s") from None
    if done.returncode != 0:
        lines = (done.stderr or "").strip().splitlines()
        raise CollectorError(lines[-1][:300] if lines else f"syft exited {done.returncode}")
    try:
        return json.loads(done.stdout)
    except json.JSONDecodeError as exc:
        raise CollectorError(f"syft did not return JSON: {exc}") from exc


def _cert_manager(target: dict, resource: str, namespace: Optional[str]) -> dict:
    """cert-manager objects, or nothing when cert-manager is not installed."""
    try:
        return _json(kubectl(target, ["get", resource, "-o", "json"], namespace))
    except KubectlError as exc:
        if "doesn't have a resource type" in str(exc):
            return {}
        raise


class K8sCollector:
    name = "k8s"
    scope_kind = "kubernetes"

    def collect(self, targets: list, engagement: Engagement) -> Iterable[dict]:
        for target in targets:
            engagement.require_in_scope("kubernetes", target)
            context = target["context"]
            cert_drafts: list[dict] = []
            config_drafts: list[dict] = []
            issuers: list[tuple[Optional[str], dict]] = []
            images: dict[str, list[str]] = {}

            for namespace in target["namespaces"]:
                secrets = secret_drafts(
                    context,
                    namespace,
                    kubectl(
                        target,
                        ["get", "secrets", "--field-selector=type=kubernetes.io/tls",
                         "-o", f"jsonpath={SECRET_JSONPATH}"],
                        namespace,
                    ),
                )
                link_ingresses(
                    secrets, context, namespace,
                    _json(kubectl(target, ["get", "ingresses.networking.k8s.io", "-o", "json"], namespace)),
                )
                cert_drafts += secrets
                config_drafts += certificate_config_drafts(
                    context, namespace,
                    _cert_manager(target, "certificates.cert-manager.io", namespace),
                )
                issuers.append((namespace, _cert_manager(target, "issuers.cert-manager.io", namespace)))
                pods = _json(kubectl(target, ["get", "pods", "-o", "json"], namespace))
                for image, locations in pod_images(context, namespace, pods).items():
                    images.setdefault(image, []).extend(locations)
            issuers.append((None, _cert_manager(target, "clusterissuers.cert-manager.io", None)))

            certs_by_location = {d["asset"]["location"]: d for d in cert_drafts}
            yield from cert_drafts
            yield from config_drafts
            for namespace, items in issuers:
                yield from issuer_drafts(context, namespace, items, certs_by_location)
            yield from jwks_drafts(
                context, _json(kubectl(target, ["get", "--raw", "/openid/v1/jwks"]))
            )

            for image, locations in sorted(images.items()):
                if not _IMAGE_REFERENCE.fullmatch(image):
                    log.warning("image reference %r is not examined: unexpected format", image)
                    continue
                try:
                    sbom = run_syft(image)
                except CollectorError as exc:
                    log.warning("image %s was not examined: %s", image, exc)
                    continue
                yield from library_drafts(image, sbom, locations)


register(K8sCollector())
```

Replace `pqc/collectors/__init__.py` with:

```python
"""Importing this package registers the built-in collectors."""
from pqc.collectors import code, k8s, ldap, tls  # noqa: F401
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `uv run pytest -q && uv run pytest tests/test_k8s_collector.py -m lab -q`
Expected: all pass. The lab test needs `lab/up.sh` to have run within the last 24 hours (the read-only token's lifetime); if it reports `Unauthorized`, run `lab/up.sh` again.

- [ ] **Step 5: Commit**

```bash
git add pqc/collectors/k8s.py pqc/collectors/__init__.py tests/test_k8s_collector.py
git commit -m "Add Kubernetes collector"
```

---

### Task 8: Graph and saved queries

**Files:**
- Create: `pqc/graph.py`, `tests/test_graph.py`
- Modify: `pqc/cli.py`, `tests/test_cli.py`

**Interfaces:**
- Consumes: `Finding` (with `relations`, `certificate.fingerprint_sha256`, `enrichment`)
- Produces:
  - `pqc.graph.build(findings: list[Finding], path: Path) -> None` (replaces any existing file)
  - `pqc.graph.QUERIES: dict[str, Query]` with `Query.description: str`, `.sql: str`, `.needs_asset: bool`
  - `pqc.graph.run_query(path: Path, name: str, asset: Optional[str] = None) -> tuple[list[str], list[tuple]]`
  - `pqc.graph.GraphError` for an unknown query, a missing `asset`, or a missing database
  - `pqc run` writes `graph.db` beside the other outputs
  - CLI: `pqc graph <engagement.yaml> [query] [--asset LOCATION]`; with no query it lists the queries; exit 2 on `GraphError`

Tables: `asset(location, type, name, environment, exposure, owner, fingerprint)`, `finding(id, location, collector, function, algorithm, key_size, quantum_risk, confidence, not_after)`, `edge(src, type, dst)`.

Relation direction. `depends_on` and `uses` mean the source depends on the target. `protects` and `runs_in` mean the target depends on the source (an Ingress depends on its certificate; a pod depends on the library in its image). The `dependency(dependent, dependency, type)` view normalises this. A relation target of `fingerprint:<hex>` becomes one edge to every other asset with that certificate fingerprint.

Saved queries:

| Name | Returns |
| --- | --- |
| `internet-classical-kex` | Internet-exposed assets whose key exchange is classical only |
| `long-lived-classical-certs` | Certificates expiring after 2030 that are RSA or ECDSA |
| `depends-on` (needs `--asset`) | Everything that depends on the asset, directly or transitively |
| `owners-by-risk` | Owners ranked by number of findings at risk |

- [ ] **Step 1: Write the failing tests**

`tests/test_graph.py`:

```python
import pytest

from pqc import graph
from pqc.finding import Finding
from tests.helpers import finding_dict

FP = "ab" * 32


def cert(location, not_after="2036-01-01", algorithm="RSA", fingerprint=None, **over):
    certificate = {
        "not_before": "2026-01-01", "not_after": not_after,
        "issuer": "CN=x", "subject": "CN=x",
    }
    if fingerprint:
        certificate["fingerprint_sha256"] = fingerprint
    return finding_dict(location=location, algorithm=algorithm, certificate=certificate, **over)


def kex(location, algorithm="X25519", risk="hndl", exposure="unknown", owner="unknown"):
    return finding_dict(
        location=location, function="key_exchange", algorithm=algorithm, key_size=None,
        quantum_risk=risk,
        policy_rule="nist/classical-key-establishment" if risk == "hndl" else "nist/hybrid-key-establishment",
        asset_type="tls_endpoint",
        enrichment={"exposure": exposure, "owner": owner},
    )


@pytest.fixture
def db(tmp_path):
    def make(*records):
        path = tmp_path / "graph.db"
        graph.build([Finding.model_validate(r) for r in records], path)
        return path

    return make


def rows(path, name, asset=None):
    return graph.run_query(path, name, asset)[1]


def test_internet_classical_kex(db):
    path = db(
        kex("tls/a:443/key-exchange", exposure="internet"),
        kex("tls/b:443/key-exchange", exposure="internal"),
        kex("tls/c:443/key-exchange", exposure="unknown"),
        kex("tls/d:443/key-exchange", algorithm="X25519MLKEM768", risk="hybrid", exposure="internet"),
        cert("tls/a:443/cert/0", enrichment={"exposure": "internet"}),
    )
    columns, result = graph.run_query(path, "internet-classical-kex")
    assert columns == ["location", "algorithm", "finding"]
    assert [r[0] for r in result] == ["tls/a:443/key-exchange"]
    assert result[0][1] == "X25519"


def test_long_lived_classical_certs(db):
    path = db(
        cert("tls/a/cert/0", not_after="2036-12-02"),
        cert("tls/b/cert/0", not_after="2031-01-01", algorithm="ECDSA", key_size=256),
        cert("tls/c/cert/0", not_after="2030-12-31"),
        cert("tls/d/cert/0", not_after="2027-01-01"),
        cert("tls/e/cert/0", not_after="2040-01-01", algorithm="ML-DSA-65", key_size=None,
             quantum_risk="pqc", policy_rule="nist/pqc-signature"),
        finding_dict(location="k8s/x/certificate/y", asset_type="certificate_config"),
    )
    result = rows(path, "long-lived-classical-certs")
    assert [(r[0], r[1], r[2]) for r in result] == [
        ("tls/b/cert/0", "ECDSA", "2031-01-01"),
        ("tls/a/cert/0", "RSA", "2036-12-02"),
    ]


def test_depends_on_follows_every_relation_kind_in_the_right_direction(db):
    secret = "k8s/c/ns/shop/secret/shop-tls/cert/0"
    path = db(
        cert(secret, relations=[{"type": "protects", "target": "k8s/c/ns/shop/ingress/shop"}]),
        finding_dict(
            location="k8s/c/ns/shop/certificate/shop-tls", asset_type="certificate_config",
            relations=[
                {"type": "depends_on", "target": "k8s/c/clusterissuer/lab-ca"},
                {"type": "uses", "target": secret},
            ],
        ),
        finding_dict(location="k8s/c/clusterissuer/lab-ca", asset_type="issuer"),
    )
    assert [(r[0], r[1], r[2]) for r in rows(path, "depends-on", secret)] == [
        ("k8s/c/ns/shop/certificate/shop-tls", "uses", 1),
        ("k8s/c/ns/shop/ingress/shop", "protects", 1),
    ]
    assert [r[0] for r in rows(path, "depends-on", "k8s/c/clusterissuer/lab-ca")] == [
        "k8s/c/ns/shop/certificate/shop-tls"
    ]
    assert rows(path, "depends-on", "k8s/c/ns/shop/ingress/shop") == []


def test_depends_on_is_transitive(db):
    path = db(
        finding_dict(location="a", relations=[{"type": "depends_on", "target": "b"}]),
        finding_dict(location="b", relations=[{"type": "depends_on", "target": "c"}]),
        finding_dict(location="c"),
    )
    assert [(r[0], r[2]) for r in rows(path, "depends-on", "c")] == [("b", 1), ("a", 2)]


def test_runs_in_means_the_pod_depends_on_the_library(db):
    lib = finding_dict(
        collector="k8s", location="image/alpine:3.14/library/libcrypto1.1",
        function="library", algorithm="OpenSSL", key_size=None,
        quantum_risk="no_pqc_support", policy_rule="nist/openssl-pqc-since-3.5",
        asset_type="library",
        library={"name": "OpenSSL", "version": "1.1.1t", "package": "libcrypto1.1"},
        relations=[{"type": "runs_in", "target": "k8s/c/ns/shop/pod/legacy-app"}],
    )
    path = db(lib)
    assert [r[0] for r in rows(path, "depends-on", "image/alpine:3.14/library/libcrypto1.1")] == [
        "k8s/c/ns/shop/pod/legacy-app"
    ]


def test_fingerprint_relation_links_a_pinned_copy_to_every_presenter(db):
    path = db(
        cert("ldap/localhost:1636/cert/0", fingerprint=FP),
        cert("ldap/localhost:1389/cert/0", fingerprint=FP),
        cert("tls/other/cert/0", fingerprint="cd" * 32),
        cert(
            "repo/directory-client/trust/directory.pem#cert-0", fingerprint=FP, collector="code",
            relations=[{"type": "depends_on", "target": f"fingerprint:{FP}"}],
        ),
    )
    pinned = "repo/directory-client/trust/directory.pem#cert-0"
    assert [r[0] for r in rows(path, "depends-on", "ldap/localhost:1636/cert/0")] == [pinned]
    assert [r[0] for r in rows(path, "depends-on", "ldap/localhost:1389/cert/0")] == [pinned]
    assert rows(path, "depends-on", "tls/other/cert/0") == []
    assert rows(path, "depends-on", pinned) == []


def test_cycles_and_dangling_targets_terminate(db):
    path = db(
        finding_dict(location="a", relations=[{"type": "depends_on", "target": "b"}]),
        finding_dict(location="b", relations=[{"type": "depends_on", "target": "a"},
                                               {"type": "uses", "target": "nowhere"},
                                               {"type": "depends_on", "target": "fingerprint:" + "00" * 32}]),
    )
    assert sorted(r[0] for r in rows(path, "depends-on", "a")) == ["a", "b"]
    assert [r[0] for r in rows(path, "depends-on", "nowhere")] == ["b", "a"]


def test_owners_by_risk(db):
    path = db(
        kex("tls/a/key-exchange", owner="team-shop"),
        cert("tls/a/cert/0", enrichment={"owner": "team-shop"}),
        cert("tls/b/cert/0"),
        kex("tls/c/key-exchange", algorithm="X25519MLKEM768", risk="hybrid", owner="team-pay"),
    )
    columns, result = graph.run_query(path, "owners-by-risk")
    assert columns == ["owner", "findings_at_risk"]
    assert result == [("team-shop", 2), ("unknown", 1)]


def test_build_replaces_an_existing_database(db):
    db(kex("tls/a/key-exchange", exposure="internet"))
    path = db(kex("tls/z/key-exchange", exposure="internet"))
    assert [r[0] for r in rows(path, "internet-classical-kex")] == ["tls/z/key-exchange"]


def test_empty_graph(db):
    path = db()
    for name, query in graph.QUERIES.items():
        assert rows(path, name, "x" if query.needs_asset else None) == []


def test_errors(db, tmp_path):
    path = db()
    with pytest.raises(graph.GraphError, match="unknown query"):
        graph.run_query(path, "nope")
    with pytest.raises(graph.GraphError, match="--asset"):
        graph.run_query(path, "depends-on")
    with pytest.raises(graph.GraphError, match="not found"):
        graph.run_query(tmp_path / "absent.db", "owners-by-risk")


def test_every_query_has_a_description():
    assert set(graph.QUERIES) == {
        "internet-classical-kex", "long-lived-classical-certs", "depends-on", "owners-by-risk",
    }
    assert all(q.description for q in graph.QUERIES.values())
```

Append to `tests/test_cli.py`:

```python
def test_run_writes_a_graph_and_graph_lists_queries(tmp_path, fake, capsys):
    fake()
    path = write_engagement(tmp_path)
    assert main(["run", str(path)]) == 0
    assert (tmp_path / "out" / "graph.db").is_file()
    capsys.readouterr()
    assert main(["graph", str(path)]) == 0
    out = capsys.readouterr().out
    for name in ["internet-classical-kex", "long-lived-classical-certs", "depends-on", "owners-by-risk"]:
        assert name in out


def test_graph_runs_a_query(tmp_path, fake, capsys):
    fake()
    path = write_engagement(tmp_path, exposure={"tls": "internet"})
    assert main(["run", str(path)]) == 0
    capsys.readouterr()
    assert main(["graph", str(path), "owners-by-risk"]) == 0
    out = capsys.readouterr().out
    assert "owner\tfindings_at_risk" in out
    assert "unknown\t2" in out
    assert main(["graph", str(path), "internet-classical-kex"]) == 0
    assert "(no rows)" in capsys.readouterr().out


@pytest.mark.parametrize(
    "args,message",
    [
        (["nope"], "unknown query"),
        (["depends-on"], "--asset"),
    ],
)
def test_graph_errors_exit_2(tmp_path, fake, capsys, args, message):
    fake()
    path = write_engagement(tmp_path)
    assert main(["run", str(path)]) == 0
    capsys.readouterr()
    assert main(["graph", str(path), *args]) == 2
    assert message in capsys.readouterr().err


def test_graph_without_a_prior_run_exits_2(tmp_path, capsys):
    assert main(["graph", str(write_engagement(tmp_path)), "owners-by-risk"]) == 2
    assert "pqc run" in capsys.readouterr().err
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `uv run pytest tests/test_graph.py tests/test_cli.py -q`
Expected: `ImportError: cannot import name 'graph' from 'pqc'`.

- [ ] **Step 3: Implement the graph**

`pqc/graph.py`:

```python
"""An embedded graph of the findings, in SQLite, and the saved queries over it.

Built fresh from the findings on every run, so there is no server to operate
and no state to migrate.
"""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from pqc.finding import Finding

SCHEMA = """
CREATE TABLE asset (
    location TEXT PRIMARY KEY, type TEXT, name TEXT, environment TEXT,
    exposure TEXT, owner TEXT, fingerprint TEXT
);
CREATE TABLE finding (
    id TEXT PRIMARY KEY, location TEXT, collector TEXT, function TEXT, algorithm TEXT,
    key_size INTEGER, quantum_risk TEXT, confidence TEXT, not_after TEXT
);
CREATE TABLE edge (src TEXT, type TEXT, dst TEXT, PRIMARY KEY (src, type, dst));

-- Who depends on whom, whichever way the relation was recorded.
CREATE VIEW dependency AS
    SELECT src AS dependent, dst AS dependency, type FROM edge
     WHERE type IN ('depends_on', 'uses')
    UNION
    SELECT dst AS dependent, src AS dependency, type FROM edge
     WHERE type IN ('protects', 'runs_in');
"""

FINGERPRINT_PREFIX = "fingerprint:"
MAX_DEPTH = 20


class GraphError(Exception):
    pass


@dataclass(frozen=True)
class Query:
    description: str
    sql: str
    needs_asset: bool = False


QUERIES: dict[str, Query] = {
    "internet-classical-kex": Query(
        "Internet-exposed assets whose key exchange is classical only",
        """
        SELECT a.location AS location, f.algorithm AS algorithm, f.id AS finding
          FROM finding f JOIN asset a ON a.location = f.location
         WHERE f.function = 'key_exchange' AND f.quantum_risk = 'hndl'
           AND a.exposure = 'internet'
         ORDER BY a.location
        """,
    ),
    "long-lived-classical-certs": Query(
        "Certificates that expire after 2030 and are signed with RSA or ECDSA",
        """
        SELECT f.location AS location, f.algorithm AS algorithm, f.not_after AS not_after
          FROM finding f
         WHERE f.not_after >= '2031-01-01' AND f.quantum_risk = 'signature'
           AND f.algorithm IN ('RSA', 'ECDSA')
         ORDER BY f.not_after, f.location
        """,
    ),
    "depends-on": Query(
        "Everything that depends on an asset, directly or transitively (needs --asset)",
        f"""
        WITH RECURSIVE reach(location, via, depth) AS (
            SELECT dependent, type, 1 FROM dependency WHERE dependency = :asset
            UNION
            SELECT d.dependent, d.type, reach.depth + 1
              FROM dependency d JOIN reach ON d.dependency = reach.location
             WHERE reach.depth < {MAX_DEPTH}
        )
        SELECT location, via, MIN(depth) AS depth
          FROM reach GROUP BY location ORDER BY depth, location
        """,
        needs_asset=True,
    ),
    "owners-by-risk": Query(
        "Owners ranked by number of findings at risk",
        """
        SELECT a.owner AS owner, COUNT(*) AS findings_at_risk
          FROM finding f JOIN asset a ON a.location = f.location
         WHERE f.quantum_risk IN ('hndl', 'signature', 'no_pqc_support')
         GROUP BY a.owner
         ORDER BY findings_at_risk DESC, a.owner
        """,
    ),
}


def build(findings: list[Finding], path: Path) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.unlink(missing_ok=True)
    db = sqlite3.connect(path)
    try:
        db.executescript(SCHEMA)
        for f in findings:
            cert = f.certificate
            db.execute(
                "INSERT OR IGNORE INTO asset VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    f.asset.location, f.asset.type, f.asset.name, f.asset.environment,
                    f.enrichment.exposure, f.enrichment.owner,
                    cert.fingerprint_sha256 if cert else None,
                ),
            )
            db.execute(
                "INSERT INTO finding VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    f.id, f.asset.location, f.collector, f.crypto.function, f.crypto.algorithm,
                    f.crypto.key_size, f.crypto.quantum_risk, f.confidence,
                    cert.not_after if cert else None,
                ),
            )
        for f in findings:
            for relation in f.relations:
                if relation.target.startswith(FINGERPRINT_PREFIX):
                    fingerprint = relation.target[len(FINGERPRINT_PREFIX):]
                    targets = [
                        row[0]
                        for row in db.execute(
                            "SELECT location FROM asset WHERE fingerprint = ? AND location != ?",
                            (fingerprint, f.asset.location),
                        )
                    ]
                else:
                    targets = [relation.target]
                for target in targets:
                    db.execute(
                        "INSERT OR IGNORE INTO edge VALUES (?, ?, ?)",
                        (f.asset.location, relation.type, target),
                    )
        db.commit()
    finally:
        db.close()


def run_query(
    path: Path, name: str, asset: Optional[str] = None
) -> tuple[list[str], list[tuple]]:
    query = QUERIES.get(name)
    if query is None:
        raise GraphError(f"unknown query {name!r} (available: {', '.join(QUERIES)})")
    if query.needs_asset and not asset:
        raise GraphError(f"query {name!r} needs --asset LOCATION")
    path = Path(path)
    if not path.is_file():
        raise GraphError(f"graph {path} not found")
    db = sqlite3.connect(path)
    try:
        cursor = db.execute(query.sql, {"asset": asset} if query.needs_asset else {})
        columns = [column[0] for column in cursor.description]
        return columns, cursor.fetchall()
    finally:
        db.close()
```

- [ ] **Step 4: Wire it into the CLI**

In `pqc/cli.py`:

Add the import `from pqc import graph`.

In `_cmd_run`, directly after the statement that writes `cbom.json`, add:

```python
    graph.build(result.findings, out_dir / "graph.db")
```

Add this function above `build_parser`:

```python
def _cmd_graph(args: argparse.Namespace) -> int:
    if not args.query:
        for name, query in graph.QUERIES.items():
            print(f"{name:28} {query.description}")
        return 0
    path = _out_dir(args.engagement) / "graph.db"
    if not path.is_file():
        print(
            f"error: {path} not found; run `pqc run {args.engagement}` first", file=sys.stderr
        )
        return 2
    try:
        columns, rows = graph.run_query(path, args.query, args.asset)
    except graph.GraphError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print("\t".join(columns))
    for row in rows:
        print("\t".join("" if value is None else str(value) for value in row))
    if not rows:
        print("(no rows)")
    return 0
```

In `build_parser`, before `return parser`, add:

```python
    graph_parser = sub.add_parser("graph", help="run a saved query over the last run's graph")
    graph_parser.add_argument("engagement", help="path to engagement.yaml")
    graph_parser.add_argument("query", nargs="?", help="query name; omit to list the queries")
    graph_parser.add_argument("--asset", help="asset location, for queries that need one")
    graph_parser.set_defaults(func=_cmd_graph)
```

- [ ] **Step 5: Run the whole suite and commit**

Run: `uv run pytest -q`
Expected: all pass.

```bash
git add pqc/graph.py pqc/cli.py tests/test_graph.py tests/test_cli.py
git commit -m "Add findings graph and saved queries"
```

---

### Task 9: Ground truth, lab engagement and end-to-end check

**Files:**
- Modify: `evals/ground_truth.yaml`, `engagements/lab/engagement.yaml`, `tests/test_evaluate.py`, `tests/test_lab_e2e.py`, `README.md`

**Interfaces:**
- Consumes: everything above.
- Produces: the step 2 exit check, automated in `tests/test_lab_e2e.py`.

- [ ] **Step 1: Extend the ground truth and the lab engagement**

Append to `evals/ground_truth.yaml` (inside `items`):

```yaml

  # The client repo pins the directory server's certificate.
  - id: gt-code-directory-client-pinned-cert
    collector: code
    location: repo/directory-client/trust/directory.pem#cert-0
    algorithm: RSA
    key_size: 2048
    quantum_risk: signature

  # Go before 1.24 has no PQC in its standard library.
  - id: gt-code-legacy-go-toolchain
    collector: code
    location: repo/legacy/go.mod#go-toolchain
    algorithm: Go
    quantum_risk: no_pqc_support

  # The directory runs on OpenSSL 3.5 and negotiates hybrid key exchange; its
  # seeded weakness is the RSA server certificate.
  - id: gt-ldap-ldaps-kex
    collector: ldap
    location: ldap/localhost:1636/key-exchange
    algorithm: X25519MLKEM768
    quantum_risk: hybrid

  - id: gt-ldap-ldaps-cert
    collector: ldap
    location: ldap/localhost:1636/cert/0
    algorithm: RSA
    key_size: 2048
    quantum_risk: signature

  - id: gt-ldap-starttls-kex
    collector: ldap
    location: ldap/localhost:1389/key-exchange
    algorithm: X25519MLKEM768
    quantum_risk: hybrid

  - id: gt-ldap-starttls-cert
    collector: ldap
    location: ldap/localhost:1389/cert/0
    algorithm: RSA
    key_size: 2048
    quantum_risk: signature

  - id: gt-k8s-ingress-cert
    collector: k8s
    location: k8s/pqc-lab/ns/shop/secret/shop-tls/cert/0
    algorithm: RSA
    key_size: 2048
    quantum_risk: signature

  - id: gt-k8s-ca-cert
    collector: k8s
    location: k8s/pqc-lab/ns/cert-manager/secret/lab-ca-keypair/cert/0
    algorithm: RSA
    key_size: 2048
    quantum_risk: signature

  - id: gt-k8s-certificate-config
    collector: k8s
    location: k8s/pqc-lab/ns/shop/certificate/shop-tls
    algorithm: RSA
    key_size: 2048
    quantum_risk: signature

  - id: gt-k8s-cluster-issuer
    collector: k8s
    location: k8s/pqc-lab/clusterissuer/lab-ca
    algorithm: RSA
    key_size: 2048
    quantum_risk: signature

  - id: gt-k8s-service-account-key
    collector: k8s
    location: k8s/pqc-lab/service-account-issuer/key/0
    algorithm: RSA
    key_size: 2048
    quantum_risk: signature

  - id: gt-k8s-image-libcrypto
    collector: k8s
    location: image/alpine:3.14/library/libcrypto1.1
    algorithm: OpenSSL
    quantum_risk: no_pqc_support

  - id: gt-k8s-image-libssl
    collector: k8s
    location: image/alpine:3.14/library/libssl1.1
    algorithm: OpenSSL
    quantum_risk: no_pqc_support
```

Replace `engagements/lab/engagement.yaml` with:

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
    - lab/repos/directory-client
  tls:
    - "localhost:8443"
    - "localhost:8444"
  ldap:
    - "localhost:1636"
    - "localhost:1389"
  kubernetes:
    - kubeconfig: lab/k8s/out/readonly.kubeconfig
      context: pqc-lab
      namespaces: [shop, cert-manager]
collectors: [code, tls, ldap, k8s]
# What a probe cannot see: these two endpoints stand in for internet-facing services.
exposure:
  "tls/localhost:8443": internet
  "tls/localhost:8444": internet
```

- [ ] **Step 2: Update the tests**

In `tests/test_evaluate.py`, replace the body of `test_ground_truth_file_loads_and_is_well_formed` with:

```python
    items = load_ground_truth(Path("evals/ground_truth.yaml"))
    assert len(items) == 22
    assert len({i["id"] for i in items}) == 22
    assert len({(i["collector"], i["location"]) for i in items}) == 22
    assert {i["collector"] for i in items} == {"code", "tls", "ldap", "k8s"}
    assert sum(1 for i in items if i.get("requires_triage")) == 1
    for item in items:
        assert item.get("requires_triage") or "algorithm" in item
```

Append to `tests/test_lab_e2e.py`:

```python
from pqc import graph


@pytest.fixture(scope="module")
def lab_graph(tmp_path_factory):
    engagement = load_engagement(Path("engagements/lab/engagement.yaml"))
    result = run(engagement, load_policy(engagement.policy_profile))
    assert result.ok, [s for s in result.surfaces if s.status != "ok"]
    path = tmp_path_factory.mktemp("graph") / "graph.db"
    graph.build(result.findings, path)
    return path


def locations(path, name, asset=None):
    return [row[0] for row in graph.run_query(path, name, asset)[1]]


def test_internet_exposed_classical_key_exchange(lab_graph):
    assert locations(lab_graph, "internet-classical-kex") == ["tls/localhost:8443/key-exchange"]


def test_long_lived_classical_certificates_span_every_environment(lab_graph):
    assert set(locations(lab_graph, "long-lived-classical-certs")) == {
        "tls/localhost:8443/cert/0",
        "ldap/localhost:1636/cert/0",
        "ldap/localhost:1389/cert/0",
        "k8s/pqc-lab/ns/shop/secret/shop-tls/cert/0",
        "k8s/pqc-lab/ns/cert-manager/secret/lab-ca-keypair/cert/0",
        "repo/directory-client/trust/directory.pem#cert-0",
    }


def test_the_client_repo_depends_on_the_directory_certificate(lab_graph):
    assert locations(lab_graph, "depends-on", "ldap/localhost:1636/cert/0") == [
        "repo/directory-client/trust/directory.pem#cert-0"
    ]


def test_what_depends_on_the_cluster_issuer_and_its_ca(lab_graph):
    assert locations(lab_graph, "depends-on", "k8s/pqc-lab/clusterissuer/lab-ca") == [
        "k8s/pqc-lab/ns/shop/certificate/shop-tls"
    ]
    assert locations(
        lab_graph, "depends-on", "k8s/pqc-lab/ns/cert-manager/secret/lab-ca-keypair/cert/0"
    ) == [
        "k8s/pqc-lab/clusterissuer/lab-ca",
        "k8s/pqc-lab/ns/shop/certificate/shop-tls",
    ]


def test_what_depends_on_the_old_library(lab_graph):
    assert locations(lab_graph, "depends-on", "image/alpine:3.14/library/libcrypto1.1") == [
        "k8s/pqc-lab/ns/shop/pod/legacy-app"
    ]


def test_owners_are_all_unknown_until_enrichment(lab_graph):
    (row,) = graph.run_query(lab_graph, "owners-by-risk")[1]
    assert row[0] == "unknown"
    assert row[1] == 18
```

(The count is the 22 seeded items minus the three hybrid key exchanges and the wrapped helper, whose risk is `unknown`.)

- [ ] **Step 3: Run everything against the lab**

Run: `uv run pytest -q && lab/up.sh >/dev/null 2>&1; uv run pqc run engagements/lab/engagement.yaml && uv run pqc eval engagements/lab/engagement.yaml && uv run pytest -m lab -q`

Expected: unit suite passes; the run shows nine surfaces, all `ok` (four repos, two TLS endpoints, two LDAP ports, one cluster) and 22 findings; eval reports 100% recall and 100% precision for `code`, `tls`, `ldap` and `k8s`; the lab tests pass.

Then run the demo queries and read the output:

```bash
uv run pqc graph engagements/lab/engagement.yaml
uv run pqc graph engagements/lab/engagement.yaml internet-classical-kex
uv run pqc graph engagements/lab/engagement.yaml long-lived-classical-certs
uv run pqc graph engagements/lab/engagement.yaml depends-on --asset ldap/localhost:1636/cert/0
uv run pqc graph engagements/lab/engagement.yaml owners-by-risk
```

Then confirm no key material or credentials are tracked or in outputs:

Run: `grep -rl "PRIVATE KEY" engagements/lab/out/ ; git status --short | grep -E "\.pem|\.key|k8s/out" ; echo "checked"`
Expected: only `checked`.

- [ ] **Step 4: Update the README**

In `README.md`:

Replace the `## Status` section's paragraph with:

```markdown
Step 2 of 6: collectors for code, TLS endpoints, LDAP and Kubernetes; a
CycloneDX CBOM; a queryable graph of the findings; eval against seeded ground
truth. Scoring, agent skills, the CI drift check and the migration blueprint
follow.
```

Replace the requirements list with:

```markdown
- Python 3.11+ and [uv](https://docs.astral.sh/uv/)
- Docker with Compose (either the `docker compose` plugin or standalone `docker-compose`), with about 1 GB of memory free for the lab
- `kubectl`
- OpenSSL 3.5 or later on the host (needed to see hybrid key exchange). The
  macOS system `openssl` is LibreSSL and will not work: `brew install openssl@3`
  and, if it is not found automatically, set `PQC_OPENSSL` to the binary.
- Syft is used for image contents. If the `syft` binary is not installed, the
  collector runs the pinned `anchore/syft` container instead.
```

In the quickstart code block, add after the `pqc eval` line:

```bash
uv run pqc graph engagements/lab/engagement.yaml
uv run pqc graph engagements/lab/engagement.yaml depends-on --asset ldap/localhost:1636/cert/0
```

Add a row to the outputs table:

```markdown
| `graph.db` | SQLite graph of assets, findings and their relations |
```

Replace the "What the lab contains" table with:

```markdown
| Target | Seeded cryptography |
| --- | --- |
| `lab/repos/payments` (Python) | RSA-2048 key generation; a helper that loads its crypto library dynamically |
| `lab/repos/auth` (JavaScript) | ES256 JWT signing; a hardcoded RS256 constant |
| `lab/repos/legacy` (Go) | RSA-2048 key generation; Go 1.22, which has no PQC in its standard library |
| `lab/repos/directory-client` (Python) | A pinned copy of the directory's RSA certificate |
| `localhost:8443` | Classical key exchange (X25519), RSA-2048 certificate |
| `localhost:8444` | Hybrid key exchange (X25519MLKEM768), ECDSA P-256 certificate |
| `localhost:1636`, `localhost:1389` | LDAP directory over LDAPS and StartTLS, RSA-2048 certificate |
| Kubernetes (`pqc-lab`) | RSA ingress certificate and CA, a cert-manager issuer and certificate request, the RSA service-account signing key, an image carrying OpenSSL 1.1.1 |
```

Add this section before `## Safety`:

```markdown
## Graph queries

`pqc graph <engagement.yaml>` lists the saved queries:

| Query | Answers |
| --- | --- |
| `internet-classical-kex` | Which internet-exposed endpoints still use classical key exchange? |
| `long-lived-classical-certs` | Which RSA or ECDSA certificates outlive 2030? |
| `depends-on --asset LOCATION` | What breaks or needs changing if this asset changes? |
| `owners-by-risk` | Who owns the most findings at risk? |

Exposure is declared in the engagement file, because a probe cannot tell
whether an endpoint faces the internet.
```

In `## Safety`, add these bullets:

```markdown
- The Kubernetes collector uses the kubeconfig, context and namespaces named in
  the engagement file, never your current context, and issues read verbs only.
- The lab's collector credential is a read-only service account. The cluster
  admin credential never leaves the lab containers.
- cert-manager's resource definitions are vendored at a pinned version
  (`lab/k8s/vendor/`, Apache-2.0); nothing is downloaded and applied at lab start.
```

- [ ] **Step 5: Commit**

```bash
git add evals/ground_truth.yaml engagements/lab/engagement.yaml tests/test_evaluate.py tests/test_lab_e2e.py README.md
git commit -m "Extend ground truth and lab engagement to Kubernetes, LDAP and the graph"
```

---

## Exit check for step 2

From the spec: cross-environment queries return the expected assets.

- [ ] `uv run pytest -q` passes
- [ ] With the lab up, `uv run pytest -m lab -q` passes
- [ ] `uv run pqc eval engagements/lab/engagement.yaml` reports 100% recall and precision for all four collectors
- [ ] `long-lived-classical-certs` returns certificates from the network, the directory, the cluster and a repo
- [ ] `depends-on --asset ldap/localhost:1636/cert/0` returns the client repo's pinned certificate
- [ ] The read-only cluster credential is refused a delete (Task 6 Step 4)
- [ ] No `PRIVATE KEY` text in `engagements/lab/out/`; no `.pem`, `.key` or `lab/k8s/out/` path tracked by git
