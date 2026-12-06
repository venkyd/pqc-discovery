# Step 4: Drift Check, Baseline and CI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A pull request that adds quantum-vulnerable cryptography fails a check, and a nightly run reports any difference between the lab and its committed baseline as a GitHub issue for a person to review.

**Architecture:** `pqc drift` compares the last run's `cbom.json` with `engagements/<name>/baseline/cbom.json` by finding id. It is plain code with no model and no network. One GitHub Actions workflow runs it two ways: on pull requests against the checkout only (code collector, no model, no secrets), and nightly against the full lab.

**Tech Stack:** As steps 1 to 3, plus GitHub Actions (`actions/checkout`, `astral-sh/setup-uv`, `actions/upload-artifact`, the preinstalled `gh` CLI).

**Spec:** `docs/superpowers/specs/2026-12-05-pqc-discovery-accelerator-design.md` (CBOM and drift, Guardrails, build order step 4).

## Global Constraints

- All earlier constraints still apply: metadata only, scope enforced in code, lab targets only, no Claude attribution in commits, run from the repo root with `export VIRTUAL_ENV=` before `uv`.
- The pull-request jobs use the `pull_request` trigger, never `pull_request_target`. They reference no secrets and have read-only permissions, so they are safe on fork pull requests.
- Every action is pinned to a full commit SHA.
- No `${{ }}` expression appears inside a `run:` script. Values reach scripts through `env:`.
- Only the nightly job may write issues. It labels them `needs-review` and never assigns or closes anything.
- The check fails on a new finding whose `quantum_risk` is `hndl` or `signature`. Findings already in the baseline never fail it.
- Text that comes from a pull request (file names, the baseline file itself) is untrusted when it is printed or written to the job summary.
- Nothing is pushed to GitHub by this plan. Pushing is the user's decision.

### Refinements to the spec made by this plan

- **Manifests are not parsed.** The pull-request check covers what the code collector reads from a checkout: source files, certificate files (`.pem`, `.crt`, `.cer`) and `go.mod`. Certificates embedded in Kubernetes manifests in a repo are not examined.
- **`--accept` merges.** Accepting replaces the baseline entries of the collectors that ran and keeps the rest, so a developer can accept a code change without the lab running. It is refused when a surface failed.
- **Triage renames are not noise.** Triage changes a finding's id. The CBOM records the original id, so a model-off run matches a baseline made with the model on. A triage result that newly reveals an at-risk algorithm is still reported.
- **One nightly issue.** The nightly job opens one issue and comments on it on later nights while it is open, rather than opening one per night.
- **The nightly model steps are optional.** They run only when the repository has an `ANTHROPIC_API_KEY` secret; otherwise the nightly run uses `--no-model`.
- **Unit tests run on pull requests too.** Not in the spec; a repo with a test suite should run it.
- **OpenSSL in CI comes from the lab image.** GitHub's Ubuntu runners ship OpenSSL 3.0. `lab/openssl-in-docker.sh` runs the lab TLS image's OpenSSL 3.5 on the host network. Verified locally: the TLS and LDAP collectors work through it.
- **What cannot be verified before a push.** The workflow has never run on GitHub. This plan verifies it with a structure test and by running the pull-request commands in a Linux container. The nightly job's lab start on a hosted runner, the issue step and model authentication by API key are unverified until the first run.

## Review Focus

1. **The baseline is missing, unreadable, not JSON, or not a CBOM this tool wrote.** Expected: exit 2 with a message saying which, never "no differences". (Tasks 1, 2)
2. **A partial run** (`--only code`). Expected: findings of collectors that did not run are not reported as gone, and `--accept` keeps them. (Tasks 1, 2)
3. **A run with a failed surface.** Expected: that collector's missing findings are not reported as gone; `--accept` is refused. (Tasks 1, 2)
4. **File names or baseline content with markup, links or control characters.** Expected: they cannot add markup to the job summary or forge a line in the log. (Task 2)
5. **A new finding that is not `hndl` or `signature`** (weakened, unknown, a library without PQC). Expected: listed as new, does not fail the pull-request check, does count for the nightly issue. (Tasks 1, 2)
6. **A pull request from a fork that edits the workflow's inputs** (the baseline, the engagement file). Expected: it can only make its own check pass visibly in the diff; it cannot reach a secret or a write token. (Task 4)

## File Structure

| File | Responsibility |
| --- | --- |
| `pqc/cbom.py` | Adds the pre-triage id to a triaged finding's component |
| `pqc/drift.py` | Reads CBOMs, compares, merges a baseline, renders text and markdown |
| `pqc/report.py` | Exposes `inert` (the existing escaping) for the drift report |
| `pqc/cli.py` | `pqc drift` |
| `engagements/lab/baseline/cbom.json` | The lab's committed baseline |
| `lab/openssl-in-docker.sh` | OpenSSL 3.5 from the lab image, for hosts without it |
| `.github/workflows/discover.yml` | Pull-request jobs (`test`, `drift`) and the `nightly` job |
| `tests/test_drift.py`, `tests/test_drift_cli.py`, `tests/test_workflow.py` | Tests |

---

### Task 1: Drift comparison and baseline merge

**Files:**
- Create: `pqc/drift.py`, `tests/test_drift.py`
- Modify: `pqc/cbom.py`
- Test: `tests/test_cbom.py`

**Interfaces:**
- Consumes: `pqc.cbom.build_cbom(findings, run_id) -> dict`; `Finding.triage.original_id`; `run.json` surfaces as written by `pqc.engine.write_outputs` (`{"collector", "target", "status", ...}`).
- Produces:
  - A `pqc:original_id` property on a CBOM component whose finding was renamed by triage.
  - `pqc.drift.FAILING_RISKS = ("hndl", "signature")`
  - `pqc.drift.DriftError`
  - `pqc.drift.Entry(id, collector, location, name, risk, original_id=None)`
  - `pqc.drift.Drift(added, removed, not_compared)` with properties `blocking`, `other`, `changed`
  - `pqc.drift.entries(document: object, source: str = "the CBOM") -> list[Entry]`
  - `pqc.drift.load_cbom(path: Path) -> dict`
  - `pqc.drift.load_surfaces(path: Path) -> list[dict]`
  - `pqc.drift.compare(baseline: dict, current: dict, surfaces: list[dict]) -> Drift`
  - `pqc.drift.merge_baseline(baseline: Optional[dict], current: dict, surfaces: list[dict]) -> dict`

- [ ] **Step 1: Write the failing tests**

Append to `tests/test_cbom.py`:

```python


def test_a_triaged_finding_carries_its_original_id():
    record = finding_dict(
        collector="code", location="repo/payments/vault.py#dynamic-crypto-import-1",
        function="key_generation", algorithm="ECDSA", key_size=256, quantum_risk="hndl",
        policy_rule="nist/classical-key-establishment", asset_type="source_code",
        triage={"verdict": "true_positive", "original_id": "code:000000000000",
                "original_algorithm": "unknown"},
    )
    component = build_cbom([Finding.model_validate(record)], "run-1")["components"][0]
    assert props(component)["pqc:original_id"] == "code:000000000000"


def test_an_untriaged_or_unrenamed_finding_has_no_original_id():
    plain = finding_dict()
    marked = finding_dict(
        location="tls/localhost:8443/cert/1",
        triage={"verdict": "false_positive", "original_id": "", "original_algorithm": "RSA"},
    )
    marked["triage"]["original_id"] = marked["id"]
    for record in (plain, marked):
        component = build_cbom([Finding.model_validate(record)], "run-1")["components"][0]
        assert "pqc:original_id" not in props(component)
```

`tests/test_drift.py`:

```python
import json

import pytest
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

from pqc.cbom import build_cbom
from pqc.drift import (
    FAILING_RISKS,
    DriftError,
    compare,
    entries,
    load_cbom,
    load_surfaces,
    merge_baseline,
)
from pqc.finding import Finding
from tests.helpers import finding_dict

CERT = finding_dict()
KEX = finding_dict(
    location="tls/a:443/key-exchange", function="key_exchange", algorithm="X25519",
    key_size=None, quantum_risk="hndl", policy_rule="nist/classical-key-establishment",
    asset_type="tls_endpoint",
)
HYBRID = finding_dict(
    location="tls/b:443/key-exchange", function="key_exchange", algorithm="X25519MLKEM768",
    key_size=None, quantum_risk="hybrid", policy_rule="nist/hybrid-key-establishment",
    asset_type="tls_endpoint",
)
KEYGEN = finding_dict(
    collector="code", location="repo/app/keys.py#rsa-keygen-1", function="key_generation",
    quantum_risk="hndl", policy_rule="nist/classical-key-establishment",
    asset_type="source_code",
)
MD5 = finding_dict(
    collector="code", location="repo/app/digest.py#md5-1", function="hash", algorithm="MD5",
    key_size=None, quantum_risk="weakened", policy_rule="nist/weak-symmetric",
    asset_type="source_code",
)
WRAPPED = finding_dict(
    collector="code", location="repo/app/vault.py#dynamic-crypto-import-1",
    function="unknown", algorithm="unknown", key_size=None, quantum_risk="unknown",
    policy_rule="nist/unmatched", asset_type="source_code", confidence="low",
)
RESOLVED = finding_dict(
    collector="code", location="repo/app/vault.py#dynamic-crypto-import-1",
    function="key_generation", algorithm="ECDSA", key_size=256, quantum_risk="hndl",
    policy_rule="nist/classical-key-establishment", asset_type="source_code",
    confidence="medium",
    triage={"verdict": "true_positive", "original_id": WRAPPED["id"],
            "original_algorithm": "unknown"},
)
BOTH = [("tls", "ok"), ("code", "ok")]


def cbom(*records):
    return build_cbom([Finding.model_validate(r) for r in records], "run-1")


def surfaces(pairs=BOTH):
    return [{"collector": c, "target": f"{c}-target", "status": s} for c, s in pairs]


def ids(group):
    return [entry.id for entry in group]


def test_the_failing_risks_are_the_two_the_design_names():
    assert FAILING_RISKS == ("hndl", "signature")


def test_the_same_findings_are_no_drift():
    drift = compare(cbom(CERT, KEYGEN), cbom(CERT, KEYGEN), surfaces())
    assert (drift.added, drift.removed, drift.not_compared) == ([], [], {})
    assert not drift.changed and drift.blocking == [] and drift.other == []


def test_a_new_finding_at_quantum_risk_blocks():
    drift = compare(cbom(CERT), cbom(CERT, KEYGEN, KEX), surfaces())
    assert sorted(ids(drift.blocking)) == sorted([KEYGEN["id"], KEX["id"]])
    assert drift.other == [] and drift.changed
    entry = next(e for e in drift.added if e.id == KEYGEN["id"])
    assert (entry.collector, entry.location, entry.name, entry.risk) == (
        "code", "repo/app/keys.py#rsa-keygen-1", "RSA-2048", "hndl")


@pytest.mark.parametrize("record", [HYBRID, MD5, WRAPPED], ids=["hybrid", "weakened", "unknown"])
def test_a_new_finding_of_another_kind_is_listed_and_does_not_block(record):
    drift = compare(cbom(CERT), cbom(CERT, record), surfaces())
    assert ids(drift.other) == [record["id"]]
    assert drift.blocking == [] and drift.changed


def test_findings_already_in_the_baseline_never_block():
    drift = compare(cbom(CERT, KEX, KEYGEN), cbom(CERT, KEX, KEYGEN), surfaces())
    assert drift.blocking == []


def test_a_finding_that_is_gone_is_listed_as_removed():
    drift = compare(cbom(CERT, KEYGEN), cbom(CERT), surfaces())
    assert ids(drift.removed) == [KEYGEN["id"]]
    assert drift.added == [] and drift.changed and drift.blocking == []


def test_a_collector_that_did_not_run_is_not_compared():
    drift = compare(cbom(CERT, KEX, KEYGEN), cbom(KEYGEN), surfaces([("code", "ok")]))
    assert drift.removed == [] and drift.added == []
    assert drift.not_compared == {"tls": "not run"}
    assert not drift.changed


def test_a_collector_with_a_failed_surface_is_not_judged_for_removals():
    pairs = [("tls", "ok"), ("tls", "failed"), ("code", "ok")]
    drift = compare(cbom(CERT, KEX, KEYGEN), cbom(KEX, HYBRID), surfaces(pairs))
    assert ids(drift.removed) == [KEYGEN["id"]]
    assert ids(drift.added) == [HYBRID["id"]]
    assert drift.not_compared == {"tls": "a surface failed"}


def test_a_model_off_run_matches_a_baseline_made_with_the_model_on():
    drift = compare(cbom(RESOLVED), cbom(WRAPPED), surfaces([("code", "ok")]))
    assert (drift.added, drift.removed) == ([], [])


def test_a_triage_result_that_reveals_a_risk_is_reported():
    drift = compare(cbom(WRAPPED), cbom(RESOLVED), surfaces([("code", "ok")]))
    assert ids(drift.blocking) == [RESOLVED["id"]]
    assert ids(drift.removed) == [WRAPPED["id"]]


def test_added_findings_are_ordered_blocking_first_then_by_location():
    drift = compare(cbom(), cbom(HYBRID, KEYGEN, KEX, MD5), surfaces())
    assert ids(drift.added) == [KEYGEN["id"], KEX["id"], MD5["id"], HYBRID["id"]]


@pytest.mark.parametrize(
    "document",
    [None, [], {}, {"bomFormat": "SPDX", "components": []},
     {"bomFormat": "CycloneDX"}, {"bomFormat": "CycloneDX", "components": {}}],
)
def test_something_that_is_not_a_cbom_is_refused(document):
    with pytest.raises(DriftError, match="is not a CycloneDX CBOM"):
        entries(document, "the baseline")


@pytest.mark.parametrize(
    "component",
    ["text", {}, {"bom-ref": "x"}, {"bom-ref": "x", "properties": "p"},
     {"bom-ref": "", "properties": [{"name": "pqc:collector", "value": "tls"},
                                    {"name": "pqc:quantum_risk", "value": "hndl"}]},
     {"bom-ref": "x", "properties": [{"name": "pqc:collector", "value": "tls"}]},
     {"bom-ref": 7, "properties": [{"name": "pqc:collector", "value": "tls"},
                                   {"name": "pqc:quantum_risk", "value": "hndl"}]}],
)
def test_a_component_this_tool_did_not_write_is_refused(component):
    with pytest.raises(DriftError, match="was not written by pqc run"):
        entries({"bomFormat": "CycloneDX", "components": [component]}, "the baseline")


def test_a_component_without_a_location_still_reads():
    document = cbom(CERT)
    del document["components"][0]["evidence"]
    assert entries(document)[0].location == ""


def test_load_cbom_reads_a_file_and_refuses_bad_ones(tmp_path):
    good = tmp_path / "cbom.json"
    good.write_text(json.dumps(cbom(CERT)))
    assert load_cbom(good)["components"][0]["bom-ref"] == CERT["id"]
    with pytest.raises(DriftError, match="cannot read"):
        load_cbom(tmp_path / "absent.json")
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(DriftError, match="is not JSON"):
        load_cbom(bad)
    bad.write_text(json.dumps({"hello": "world"}))
    with pytest.raises(DriftError, match="is not a CycloneDX CBOM"):
        load_cbom(bad)


def test_load_surfaces_reads_run_json_and_refuses_bad_ones(tmp_path):
    path = tmp_path / "run.json"
    path.write_text(json.dumps({"run_id": "r", "ok": True, "surfaces": surfaces()}))
    assert [s["collector"] for s in load_surfaces(path)] == ["tls", "code"]
    with pytest.raises(DriftError, match="cannot read"):
        load_surfaces(tmp_path / "absent.json")
    for text in ("{not json", "[]", json.dumps({"surfaces": "x"}),
                 json.dumps({"surfaces": [{"collector": "tls"}]}),
                 json.dumps({"surfaces": [{"collector": 1, "status": "ok"}]})):
        path.write_text(text)
        with pytest.raises(DriftError, match="is not a run record"):
            load_surfaces(path)


def refs(document):
    return [c["bom-ref"] for c in document["components"]]


def test_the_first_baseline_is_the_run():
    merged = merge_baseline(None, cbom(KEYGEN, CERT), surfaces())
    assert refs(merged) == sorted([KEYGEN["id"], CERT["id"]])
    assert merged["bomFormat"] == "CycloneDX" and merged["specVersion"] == "1.6"


def test_accepting_a_partial_run_keeps_what_was_not_run():
    merged = merge_baseline(cbom(CERT, KEX, KEYGEN), cbom(MD5), surfaces([("code", "ok")]))
    assert refs(merged) == sorted([CERT["id"], KEX["id"], MD5["id"]])


def test_accepting_replaces_what_the_run_examined():
    merged = merge_baseline(cbom(CERT, KEYGEN), cbom(KEX, KEYGEN), surfaces())
    assert refs(merged) == sorted([KEX["id"], KEYGEN["id"]])


def test_a_run_with_a_failed_surface_is_not_accepted():
    pairs = [("tls", "failed"), ("code", "ok")]
    with pytest.raises(DriftError, match="did not examine every surface \\(tls\\)"):
        merge_baseline(cbom(CERT), cbom(KEYGEN), surfaces(pairs))


def test_a_merged_baseline_is_stable_and_valid():
    first = merge_baseline(cbom(CERT, KEX), cbom(KEYGEN), surfaces([("code", "ok")]))
    again = merge_baseline(first, cbom(KEYGEN), surfaces([("code", "ok")]))
    assert first == again
    assert first["serialNumber"].startswith("urn:uuid:")
    other = merge_baseline(first, cbom(MD5), surfaces([("code", "ok")]))
    assert other["serialNumber"] != first["serialNumber"]
    errors = JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(first))
    assert errors is None, errors


def test_merging_refuses_a_baseline_it_cannot_read():
    with pytest.raises(DriftError, match="is not a CycloneDX CBOM"):
        merge_baseline({"hello": "world"}, cbom(KEYGEN), surfaces())
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `uv run pytest tests/test_drift.py tests/test_cbom.py -q`
Expected: FAIL. `tests/test_drift.py` cannot import `pqc.drift`; the first new CBOM test fails with `KeyError: 'pqc:original_id'`.

- [ ] **Step 3: Record the original id in the CBOM**

In `pqc/cbom.py`, in `_properties`, add this after the `if finding.library:` block and before the `return`:

```python
    if finding.triage and finding.triage.original_id != finding.id:
        values["pqc:original_id"] = finding.triage.original_id
```

- [ ] **Step 4: Write the drift module**

`pqc/drift.py`:

```python
"""Compares a run's CBOM with the engagement's committed baseline, by finding id.

A finding is new when its id is not in the baseline. Triage renames a finding
(the id includes the algorithm), so a baseline entry is also known by the id it
had before triage: a run without the model then matches a baseline made with it.
"""
from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

FAILING_RISKS = ("hndl", "signature")
_NAMESPACE = uuid.UUID("6f1d2a9e-5c1b-4c7e-9a43-0d5f6f0b7c11")


class DriftError(Exception):
    pass


@dataclass(frozen=True)
class Entry:
    id: str
    collector: str
    location: str
    name: str
    risk: str
    original_id: Optional[str] = None


@dataclass
class Drift:
    added: list[Entry] = field(default_factory=list)
    removed: list[Entry] = field(default_factory=list)
    not_compared: dict[str, str] = field(default_factory=dict)  # collector -> why

    @property
    def blocking(self) -> list[Entry]:
        return [entry for entry in self.added if entry.risk in FAILING_RISKS]

    @property
    def other(self) -> list[Entry]:
        return [entry for entry in self.added if entry.risk not in FAILING_RISKS]

    @property
    def changed(self) -> bool:
        return bool(self.added or self.removed)


def _entry(component: object, source: str) -> Entry:
    problem = DriftError(f"{source} has a component that was not written by pqc run")
    if not isinstance(component, dict) or not isinstance(component.get("properties"), list):
        raise problem
    properties = {
        p.get("name"): p.get("value") for p in component["properties"] if isinstance(p, dict)
    }
    ref = component.get("bom-ref")
    collector = properties.get("pqc:collector")
    risk = properties.get("pqc:quantum_risk")
    if not all(isinstance(value, str) and value for value in (ref, collector, risk)):
        raise problem
    evidence = component.get("evidence")
    occurrences = evidence.get("occurrences") if isinstance(evidence, dict) else None
    first = occurrences[0] if isinstance(occurrences, list) and occurrences else {}
    location = first.get("location", "") if isinstance(first, dict) else ""
    original = properties.get("pqc:original_id")
    return Entry(
        id=ref, collector=collector, location=str(location),
        name=str(component.get("name", "")), risk=risk,
        original_id=original if isinstance(original, str) and original else None,
    )


def entries(document: object, source: str = "the CBOM") -> list[Entry]:
    """One entry per component. Raises DriftError unless this is a CBOM from pqc run."""
    if (
        not isinstance(document, dict)
        or document.get("bomFormat") != "CycloneDX"
        or not isinstance(document.get("components"), list)
    ):
        raise DriftError(f"{source} is not a CycloneDX CBOM")
    return [_entry(component, source) for component in document["components"]]


def _read_json(path: Path) -> object:
    try:
        text = Path(path).read_text()
    except OSError as exc:
        raise DriftError(f"cannot read {path}: {exc.strerror or exc}") from None
    try:
        return json.loads(text)
    except ValueError:
        raise DriftError(f"{path} is not JSON") from None


def load_cbom(path: Path) -> dict:
    document = _read_json(path)
    entries(document, str(path))
    return document


def load_surfaces(path: Path) -> list[dict]:
    """The surfaces of the last run, from its run.json."""
    record = _read_json(path)
    surfaces = record.get("surfaces") if isinstance(record, dict) else None
    ok = isinstance(surfaces, list) and all(
        isinstance(s, dict) and isinstance(s.get("collector"), str)
        and isinstance(s.get("status"), str)
        for s in surfaces
    )
    if not ok:
        raise DriftError(f"{path} is not a run record")
    return surfaces


def _coverage(surfaces: list[dict]) -> tuple[set[str], set[str]]:
    """Collectors whose every surface was examined, and those with a failure."""
    seen = {s["collector"] for s in surfaces}
    failed = {s["collector"] for s in surfaces if s["status"] != "ok"}
    return seen - failed, failed


def _order(entry: Entry) -> tuple:
    return (entry.risk not in FAILING_RISKS, entry.location, entry.id)


def compare(baseline: dict, current: dict, surfaces: list[dict]) -> Drift:
    base, now = entries(baseline, "the baseline"), entries(current, "the run")
    complete, failed = _coverage(surfaces)
    known = {e.id for e in base} | {e.original_id for e in base if e.original_id}
    found = {e.id for e in now}
    added = [e for e in now if e.id not in known]
    removed = [
        e for e in base
        if e.collector in complete and e.id not in found and e.original_id not in found
    ]
    not_compared = {name: "a surface failed" for name in sorted(failed)}
    for name in sorted({e.collector for e in base} - complete - failed):
        not_compared[name] = "not run"
    return Drift(sorted(added, key=_order), sorted(removed, key=_order), not_compared)


def merge_baseline(baseline: Optional[dict], current: dict, surfaces: list[dict]) -> dict:
    """The baseline after accepting a run: the run's findings, plus the baseline's
    findings from collectors the run did not include."""
    complete, failed = _coverage(surfaces)
    if failed:
        raise DriftError(
            f"the last run did not examine every surface ({', '.join(sorted(failed))}); "
            "a baseline is only accepted from a run with no failures"
        )
    entries(current, "the run")
    kept = []
    if baseline is not None:
        base_entries = entries(baseline, "the baseline")  # validates before it is read
        for component, entry in zip(baseline["components"], base_entries):
            if entry.collector not in complete:
                kept.append(component)
    by_ref = {c["bom-ref"]: c for c in kept + current["components"]}
    components = [by_ref[ref] for ref in sorted(by_ref)]
    serial = uuid.uuid5(_NAMESPACE, "baseline:" + " ".join(sorted(by_ref)))
    return {
        "bomFormat": "CycloneDX",
        "specVersion": current.get("specVersion", "1.6"),
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": current.get("metadata", {}),
        "components": components,
    }
```

- [ ] **Step 5: Run the tests to verify they pass**

Run: `uv run pytest tests/test_drift.py tests/test_cbom.py -q`
Expected: PASS.

Run: `uv run pytest -q`
Expected: PASS (all earlier tests still pass).

- [ ] **Step 6: Commit**

```bash
git add pqc/drift.py pqc/cbom.py tests/test_drift.py tests/test_cbom.py
git commit -m "Add drift comparison against a committed baseline"
```

---

### Task 2: `pqc drift` command and its report

**Files:**
- Modify: `pqc/drift.py`, `pqc/report.py`, `pqc/cli.py`
- Create: `tests/test_drift_cli.py`
- Test: `tests/test_drift.py`

**Interfaces:**
- Consumes: everything Task 1 produces; `pqc.report._cell` (escaping added in step 3); `tests.helpers.make_cert_pem`; `tests.test_engine.Fake`.
- Produces:
  - `pqc.report.inert(value: object) -> str` (the existing `_cell`, made public; `_cell` stays as an alias)
  - `pqc.drift.text_lines(drift: Drift) -> list[str]`
  - `pqc.drift.render(drift: Drift, name: str, command: str) -> str` (markdown)
  - `pqc drift ENGAGEMENT [--baseline PATH] [--accept] [--fail-on at-risk|any] [--report FILE]`, exit 0 pass, 1 drift that fails, 2 error

- [ ] **Step 1: Write the failing tests**

Append to `tests/test_drift.py`:

```python


def test_text_lines_group_the_differences():
    from pqc.drift import text_lines

    drift = compare(cbom(CERT, KEX), cbom(KEX, KEYGEN, MD5), surfaces())
    lines = text_lines(drift)
    assert lines[0] == "new, at quantum risk (1):"
    assert KEYGEN["id"] in lines[1] and "repo/app/keys.py#rsa-keygen-1" in lines[1]
    assert "RSA-2048" in lines[1] and "hndl" in lines[1]
    assert "new, other (1):" in lines and "no longer found (1):" in lines
    assert text_lines(compare(cbom(CERT), cbom(CERT), surfaces())) == [
        "no differences from the baseline"]


def test_text_lines_say_what_was_not_compared():
    from pqc.drift import text_lines

    drift = compare(cbom(CERT, KEYGEN), cbom(KEYGEN), surfaces([("code", "ok")]))
    assert text_lines(drift) == ["no differences from the baseline",
                                 "not compared: tls (not run)"]


def hostile():
    from pqc.drift import Drift, Entry

    entry = Entry(id="code:x\nPASS", collector="code",
                  location="repo/a/[x](https://evil.example/y)\n<img src=x>.crt#cert-0",
                  name="RSA`-2048|", risk="signature\x1b[2K")
    return Drift(added=[entry], removed=[entry])


def test_text_lines_cannot_be_broken_by_what_they_print():
    from pqc.drift import text_lines

    for line in text_lines(hostile()):
        assert line.isprintable()


def test_the_markdown_report_escapes_what_it_shows():
    from pqc.drift import render

    text = render(hostile(), "lab", "pqc drift e.yaml --accept")
    assert "](https://evil.example" not in text
    assert " <img" not in text and "\x1b" not in text
    for line in text.splitlines():
        if line.startswith("|"):
            assert line.count("|") - line.count("\\|") == 5


def test_the_markdown_report_states_the_result_and_how_to_accept():
    from pqc.drift import render

    failing = render(compare(cbom(CERT), cbom(CERT, KEYGEN), surfaces()), "lab",
                     "pqc drift e.yaml --accept")
    assert failing.startswith("## PQC drift: lab\n")
    assert "1 new finding at quantum risk" in failing
    assert "### New, at quantum risk" in failing and KEYGEN["id"] in failing
    assert "pqc drift e.yaml --accept" in failing
    clean = render(compare(cbom(CERT), cbom(CERT), surfaces()), "lab", "x")
    assert "No differences from the baseline." in clean
    assert "###" not in clean and "--accept" not in clean
    partial = render(compare(cbom(CERT, KEYGEN), cbom(KEYGEN), surfaces([("code", "ok")])),
                     "lab", "x")
    assert "Not compared: tls (not run)" in partial
```

`tests/test_drift_cli.py`:

```python
import json

import pytest
import yaml

from pqc.cli import main
from pqc.collectors import base
from tests.helpers import make_cert_pem
from tests.test_engine import Fake


def write_engagement(tmp_path, **overrides):
    data = {
        "name": "lab", "tier": "small", "policy_profile": "nist", "model_mode": "off",
        "scope": {"tls": ["a:1", "b:2"]}, "collectors": ["fake"],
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


def test_a_pull_request_adding_an_rsa_certificate_fails_the_check(tmp_path, capsys):
    repo = tmp_path / "service"
    repo.mkdir()
    (repo / "app.py").write_text("print('hello')\n")
    path = write_engagement(tmp_path, scope={"repos": [str(repo)]}, collectors=["code"])
    assert main(["run", str(path)]) == 0
    assert main(["drift", str(path), "--accept"]) == 0
    assert main(["drift", str(path)]) == 0

    (repo / "certs").mkdir()
    (repo / "certs" / "server.crt").write_text(make_cert_pem("rsa"))
    assert main(["run", str(path)]) == 0
    capsys.readouterr()
    report = tmp_path / "drift.md"
    assert main(["drift", str(path), "--report", str(report)]) == 1
    out = capsys.readouterr().out
    assert "new, at quantum risk (1):" in out
    assert "repo/service/certs/server.crt#cert-0" in out and "RSA-2048" in out
    assert "FAIL" in out and "--accept" in out
    assert "repo/service/certs/server.crt#cert-0" in report.read_text()

    assert main(["drift", str(path), "--accept"]) == 0
    assert main(["drift", str(path)]) == 0


def test_drift_without_a_run_exits_2(tmp_path, capsys):
    assert main(["drift", str(write_engagement(tmp_path))]) == 2
    assert "run `pqc run" in capsys.readouterr().err


def test_drift_without_a_baseline_exits_2_and_says_how_to_make_one(tmp_path, fake, capsys):
    fake()
    path = write_engagement(tmp_path)
    assert main(["run", str(path)]) == 0
    capsys.readouterr()
    assert main(["drift", str(path)]) == 2
    err = capsys.readouterr().err
    assert "no baseline at" in err and "--accept" in err


def test_accept_writes_the_baseline_next_to_the_engagement(tmp_path, fake, capsys):
    fake()
    path = write_engagement(tmp_path)
    assert main(["run", str(path)]) == 0
    assert main(["drift", str(path), "--accept"]) == 0
    baseline = json.loads((tmp_path / "baseline" / "cbom.json").read_text())
    assert len(baseline["components"]) == 2
    assert "baseline written to" in capsys.readouterr().out
    assert main(["drift", str(path)]) == 0
    assert "PASS" in capsys.readouterr().out


@pytest.mark.parametrize("content", ["{not json", '{"hello": "world"}', "[]"])
def test_a_baseline_that_cannot_be_read_exits_2(tmp_path, fake, capsys, content):
    fake()
    path = write_engagement(tmp_path)
    assert main(["run", str(path)]) == 0
    (tmp_path / "baseline").mkdir()
    (tmp_path / "baseline" / "cbom.json").write_text(content)
    capsys.readouterr()
    assert main(["drift", str(path)]) == 2
    assert "error:" in capsys.readouterr().err
    assert main(["drift", str(path), "--accept"]) == 2


def test_a_missing_engagement_file_exits_2(tmp_path, capsys):
    assert main(["drift", str(tmp_path / "absent.yaml")]) == 2
    assert "error:" in capsys.readouterr().err


def test_a_removed_finding_fails_only_when_asked(tmp_path, fake, capsys):
    fake()
    path = write_engagement(tmp_path)
    assert main(["run", str(path)]) == 0
    assert main(["drift", str(path), "--accept"]) == 0
    path = write_engagement(tmp_path, scope={"tls": ["a:1"]})
    assert main(["run", str(path)]) == 0
    capsys.readouterr()
    assert main(["drift", str(path)]) == 0
    out = capsys.readouterr().out
    assert "no longer found (1):" in out and "PASS" in out
    assert main(["drift", str(path), "--fail-on", "any"]) == 1
    assert "FAIL" in capsys.readouterr().out


def test_a_run_with_a_failed_surface_cannot_be_accepted(tmp_path, fake, capsys):
    fake(fail_on="b:2")
    path = write_engagement(tmp_path)
    assert main(["run", str(path)]) == 1
    capsys.readouterr()
    assert main(["drift", str(path), "--accept"]) == 2
    assert "did not examine every surface" in capsys.readouterr().err
    assert not (tmp_path / "baseline" / "cbom.json").exists()


def test_another_baseline_can_be_named(tmp_path, fake, capsys):
    fake()
    path = write_engagement(tmp_path)
    other = tmp_path / "elsewhere" / "base.json"
    assert main(["run", str(path)]) == 0
    assert main(["drift", str(path), "--accept", "--baseline", str(other)]) == 0
    assert other.is_file() and not (tmp_path / "baseline").exists()
    assert main(["drift", str(path), "--baseline", str(other)]) == 0
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `uv run pytest tests/test_drift.py tests/test_drift_cli.py -q`
Expected: FAIL. `text_lines` and `render` cannot be imported; `pqc drift` is an invalid choice (argparse exits with `SystemExit: 2`).

- [ ] **Step 3: Make the escaping public**

In `pqc/report.py`, rename the function `_cell` to `inert` (keep its body and docstring) and add this line directly under it:

```python
_cell = inert
```

- [ ] **Step 4: Add the two renderers to `pqc/drift.py`**

Add `from pqc.report import inert` to the imports, and append:

```python
def _plain(value: object) -> str:
    """One printable line, so nothing printed can forge another line of output."""
    return "".join(ch if ch.isprintable() else "?" for ch in str(value))


def _groups(drift: Drift) -> list[tuple[str, list[Entry]]]:
    return [
        ("new, at quantum risk", drift.blocking),
        ("new, other", drift.other),
        ("no longer found", drift.removed),
    ]


def text_lines(drift: Drift) -> list[str]:
    lines = []
    for title, group in _groups(drift):
        if group:
            lines.append(f"{title} ({len(group)}):")
            lines += [
                f"  {_plain(e.risk):14} {_plain(e.name):16} {_plain(e.location)}  {_plain(e.id)}"
                for e in group
            ]
    if not drift.changed:
        lines.append("no differences from the baseline")
    lines += [f"not compared: {_plain(name)} ({why})" for name, why in drift.not_compared.items()]
    return lines


def render(drift: Drift, name: str, command: str) -> str:
    """The comparison as markdown, for a job summary or an issue body. `command`
    is what accepts the differences."""
    count = len(drift.blocking)
    if count:
        result = f"{count} new finding{'s' if count != 1 else ''} at quantum risk."
    elif drift.changed:
        result = "No new findings at quantum risk. Other differences are listed below."
    else:
        result = "No differences from the baseline."
    lines = [f"## PQC drift: {inert(_plain(name))}", "", result]
    for title, group in _groups(drift):
        if not group:
            continue
        lines += ["", f"### {title[0].upper()}{title[1:]}", "",
                  "| Risk | Cryptography | Location | Finding |", "| --- | --- | --- | --- |"]
        lines += [
            f"| {inert(_plain(e.risk))} | {inert(_plain(e.name))} | "
            f"{inert(_plain(e.location))} | {inert(_plain(e.id))} |"
            for e in group
        ]
    if drift.not_compared:
        listed = ", ".join(f"{inert(_plain(n))} ({why})" for n, why in drift.not_compared.items())
        lines += ["", f"Not compared: {listed}."]
    if drift.changed:
        lines += [
            "",
            "To accept these differences, run the command below and commit the baseline, "
            "so the change is visible in review:",
            "",
            f"    {command}",
        ]
    return "\n".join(lines) + "\n"
```

- [ ] **Step 5: Add the command**

In `pqc/cli.py`:

Change the module docstring's first line to `"""Command line entry point: pqc run | eval | graph | drift."""`.

Change `from pqc import graph` to `from pqc import drift, graph`.

Add this function above `build_parser`:

```python
def _cmd_drift(args: argparse.Namespace) -> int:
    out_dir = _out_dir(args.engagement)
    baseline_path = (
        Path(args.baseline) if args.baseline
        else Path(args.engagement).parent / "baseline" / "cbom.json"
    )
    accept = f"pqc drift {args.engagement} --accept"
    try:
        engagement = load_engagement(Path(args.engagement))
        if not (out_dir / "cbom.json").is_file() or not (out_dir / "run.json").is_file():
            raise drift.DriftError(
                f"{out_dir / 'cbom.json'} not found; run `pqc run {args.engagement}` first"
            )
        current = drift.load_cbom(out_dir / "cbom.json")
        surfaces = drift.load_surfaces(out_dir / "run.json")
        if args.accept:
            previous = drift.load_cbom(baseline_path) if baseline_path.is_file() else None
            merged = drift.merge_baseline(previous, current, surfaces)
            baseline_path.parent.mkdir(parents=True, exist_ok=True)
            baseline_path.write_text(json.dumps(merged, indent=2) + "\n")
            print(f"baseline written to {baseline_path}: {len(merged['components'])} findings")
            return 0
        if not baseline_path.is_file():
            raise drift.DriftError(
                f"no baseline at {baseline_path}; create one with `{accept}` and commit it"
            )
        result = drift.compare(drift.load_cbom(baseline_path), current, surfaces)
    except (EngagementError, drift.DriftError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    print(f"drift against {baseline_path}")
    for line in drift.text_lines(result):
        print(line)
    if args.report:
        Path(args.report).write_text(drift.render(result, engagement.name, accept))
    failing = result.changed if args.fail_on == "any" else bool(result.blocking)
    if failing:
        print(
            "FAIL: the run differs from the baseline. Remove the new cryptography, or accept "
            f"it with `{accept}` and commit the baseline."
        )
        return 1
    print("PASS")
    return 0
```

In `build_parser`, add before `return parser`:

```python
    drift_parser = sub.add_parser(
        "drift", help="compare the last run with the engagement's baseline"
    )
    drift_parser.add_argument("engagement", help="path to engagement.yaml")
    drift_parser.add_argument(
        "--baseline", help="baseline CBOM (default: baseline/cbom.json beside the engagement)"
    )
    drift_parser.add_argument(
        "--accept", action="store_true",
        help="write the last run into the baseline instead of comparing",
    )
    drift_parser.add_argument(
        "--fail-on", choices=["at-risk", "any"], default="at-risk",
        help="at-risk: fail on new hndl or signature findings (default); any: on any difference",
    )
    drift_parser.add_argument("--report", help="also write the comparison as markdown here")
    drift_parser.set_defaults(func=_cmd_drift)
```

- [ ] **Step 6: Run the tests to verify they pass**

Run: `uv run pytest tests/test_drift.py tests/test_drift_cli.py tests/test_report.py -q`
Expected: PASS.

Run: `uv run pytest -q`
Expected: PASS.

- [ ] **Step 7: Commit**

```bash
git add pqc/drift.py pqc/report.py pqc/cli.py tests/test_drift.py tests/test_drift_cli.py
git commit -m "Add pqc drift: compare with the baseline, accept, and report"
```

---

### Task 3: The lab baseline and OpenSSL for hosts without 3.5

**Files:**
- Create: `engagements/lab/baseline/cbom.json`, `lab/openssl-in-docker.sh`
- Modify: `tests/test_lab_e2e.py`, `README.md`

**Interfaces:**
- Consumes: `pqc drift --accept` (Task 2); the running lab; `PQC_OPENSSL` (step 1).
- Produces: the committed baseline the workflow compares against; `lab/openssl-in-docker.sh`, usable as `PQC_OPENSSL`.

This task needs the lab running (`lab/up.sh`). The baseline run uses the model (about 10 cents), so the baseline holds the triaged form of the wrapped helper.

- [ ] **Step 1: Write the failing lab test**

Append to `tests/test_lab_e2e.py`:

```python


def test_the_lab_matches_its_committed_baseline():
    from dataclasses import asdict

    from pqc.cbom import build_cbom
    from pqc.drift import compare, load_cbom

    engagement = load_engagement(Path("engagements/lab/engagement.yaml"))
    result = run(engagement, load_policy(engagement.policy_profile))
    assert result.ok
    drift = compare(
        load_cbom(Path("engagements/lab/baseline/cbom.json")),
        build_cbom(result.findings, result.run_id),
        [asdict(s) for s in result.surfaces],
    )
    assert (drift.added, drift.removed, drift.not_compared) == ([], [], {})
```

- [ ] **Step 2: Run it to verify it fails**

Run: `uv run pytest -m lab -q -k baseline`
Expected: FAIL with `DriftError: cannot read engagements/lab/baseline/cbom.json`.

- [ ] **Step 3: Write the OpenSSL wrapper**

`lab/openssl-in-docker.sh`:

```sh
#!/bin/sh
# OpenSSL 3.5 from the lab's TLS image, on the host network. Use it as
# PQC_OPENSSL on a Linux host whose own OpenSSL is older than 3.5 (GitHub's
# Ubuntu runners, for one). Needs the lab images built: lab/up.sh.
exec docker run --rm -i --network host --entrypoint openssl pqc-lab-tls-classical "$@"
```

```bash
chmod +x lab/openssl-in-docker.sh
```

Run: `PQC_OPENSSL="$PWD/lab/openssl-in-docker.sh" uv run pqc run engagements/lab/engagement.yaml --no-model --only tls --only ldap`
Expected: four surfaces `ok` with 2 findings each.

- [ ] **Step 4: Create the baseline from a full lab run**

```bash
uv run pqc run engagements/lab/engagement.yaml
uv run pqc eval engagements/lab/engagement.yaml
uv run pqc drift engagements/lab/engagement.yaml --accept
uv run pqc drift engagements/lab/engagement.yaml
```

Expected: 22 findings from 9 surfaces, all `ok`; recall and precision 100%; `baseline written to engagements/lab/baseline/cbom.json: 22 findings`; then `no differences from the baseline` and `PASS`.

If the Kubernetes surface fails with `Unauthorized`, the lab's 24-hour read-only token has expired: run `lab/up.sh` again and repeat.

Check that the baseline holds metadata only:

Run: `grep -c "PRIVATE KEY\|BEGIN CERTIFICATE" engagements/lab/baseline/cbom.json`
Expected: `0`.

Check the triaged entry carries its original id:

Run: `grep -c "pqc:original_id" engagements/lab/baseline/cbom.json`
Expected: `1`.

- [ ] **Step 5: Check the pull-request path against the baseline**

```bash
uv run pqc run engagements/lab/engagement.yaml --only code --no-model
uv run pqc drift engagements/lab/engagement.yaml
```

Expected: `no differences from the baseline`, then `not compared:` lines for `k8s`, `ldap` and `tls` (not run), then `PASS`, exit 0.

Then prove the exit check on the real lab repo, and undo it:

```bash
mkdir -p lab/repos/payments/certs
uv run python -c "from tests.helpers import make_cert_pem; open('lab/repos/payments/certs/server.crt','w').write(make_cert_pem('rsa'))"
uv run pqc run engagements/lab/engagement.yaml --only code --no-model
uv run pqc drift engagements/lab/engagement.yaml; echo "exit $?"
rm -r lab/repos/payments/certs
```

Expected: `new, at quantum risk (1):` naming `repo/payments/certs/server.crt#cert-0` with `RSA-2048`, `FAIL`, and `exit 1`. After the `rm`, `git status --short lab/` shows nothing.

- [ ] **Step 6: Run the lab tests**

Run: `uv run pytest -m lab -q`
Expected: PASS, including `test_the_lab_matches_its_committed_baseline`.

- [ ] **Step 7: Update the README**

In `README.md`:

Replace the `## Status` paragraph with:

````markdown
Step 4 of 6: collectors for code, TLS endpoints, LDAP and Kubernetes; a
CycloneDX CBOM; a queryable graph; deterministic scoring; three guarded model
skills; a ranked report with issue drafts; a drift check against a committed
baseline, run on pull requests and nightly. The migration blueprint follows.
````

Add to the Quickstart commands, after the `pqc graph ... depends-on` line:

````markdown
uv run pqc drift engagements/lab/engagement.yaml
````

Add this section before `## Graph queries`:

````markdown
## Drift check

`engagements/lab/baseline/cbom.json` is the accepted state of the estate, and
it is committed. `pqc drift` compares the last run with it, by finding id.

```bash
uv run pqc run engagements/lab/engagement.yaml --only code --no-model
uv run pqc drift engagements/lab/engagement.yaml
```

It exits 1 when the run has a finding at quantum risk (`hndl` or `signature`)
that the baseline does not, 0 otherwise, and 2 when it cannot compare (no run,
no baseline, a baseline it cannot read). Other new findings and findings that
are gone are listed and do not fail it; `--fail-on any` makes any difference
fail. Collectors that did not run are not compared.

To accept a change, update the baseline in the same pull request so the
acceptance is visible in review:

```bash
uv run pqc drift engagements/lab/engagement.yaml --accept
git add engagements/lab/baseline/cbom.json
```

`--accept` replaces the entries of the collectors that ran and keeps the rest.
It is refused when a surface failed.

`.github/workflows/discover.yml` runs this two ways:

| Job | When | What it does |
| --- | --- | --- |
| `test`, `drift` | Every pull request | Unit tests; code collector on the checkout, no model, no secrets; fails on new cryptography at quantum risk |
| `nightly` | 03:17 UTC and on demand | Starts the lab, runs every collector, and opens or updates one `needs-review` issue when anything differs from the baseline |

The nightly job uses the model only if the repository has an
`ANTHROPIC_API_KEY` secret. Without it the run uses `--no-model`.
````

Add to the requirements list, after the OpenSSL item:

````markdown
- On Linux without OpenSSL 3.5, `PQC_OPENSSL="$PWD/lab/openssl-in-docker.sh"`
  uses the lab image's OpenSSL once the lab is up.
````

- [ ] **Step 8: Commit**

```bash
git add engagements/lab/baseline/cbom.json lab/openssl-in-docker.sh tests/test_lab_e2e.py README.md
git commit -m "Add the lab baseline and an OpenSSL wrapper for hosts without 3.5"
```

---

### Task 4: The workflow

**Files:**
- Create: `.github/workflows/discover.yml`, `tests/test_workflow.py`

**Interfaces:**
- Consumes: `pqc run --only code --no-model`, `pqc drift --report`, `pqc drift --fail-on any`, `pqc eval`, `lab/up.sh`, `lab/down.sh`, `lab/openssl-in-docker.sh`, the committed baseline.
- Produces: the workflow. Pinned actions (resolved with `git ls-remote` on 2026-12-05):
  - `actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09` (v5.1.0)
  - `astral-sh/setup-uv@37802adc94f370d6bfd71619e3f0bf239e1f3b78` (v7.6.0)
  - `actions/upload-artifact@330a01c490aca151604b8cf639adc76d48f6c5d4` (v5.0.0)

- [ ] **Step 1: Write the failing test**

`tests/test_workflow.py`:

```python
"""The CI workflow's safety properties, checked from its text. A pull request
from a fork runs the `test` and `drift` jobs with that fork's code, so those
jobs must hold nothing worth taking."""
import re
from pathlib import Path

import pytest
import yaml

PATH = Path(".github/workflows/discover.yml")
PULL_REQUEST_JOBS = ("test", "drift")


@pytest.fixture(scope="module")
def workflow():
    return yaml.safe_load(PATH.read_text())


def triggers(workflow):
    # YAML reads the bare key `on` as the boolean true.
    return workflow.get("on", workflow.get(True))


def steps(job):
    return job["steps"]


def test_it_runs_on_pull_requests_nightly_and_on_demand(workflow):
    assert set(triggers(workflow)) == {"pull_request", "schedule", "workflow_dispatch"}
    assert "pull_request_target" not in PATH.read_text()


def test_the_default_permission_is_read_only(workflow):
    assert workflow["permissions"] == {"contents": "read"}


def test_the_jobs_are_the_three_expected(workflow):
    assert set(workflow["jobs"]) == {"test", "drift", "nightly"}


@pytest.mark.parametrize("name", PULL_REQUEST_JOBS)
def test_pull_request_jobs_hold_no_secret_and_no_write_permission(workflow, name):
    job = workflow["jobs"][name]
    assert "permissions" not in job
    assert job["if"] == "github.event_name == 'pull_request'"
    text = yaml.safe_dump(job)
    assert "secrets." not in text and "github.token" not in text and "GH_TOKEN" not in text
    for step in steps(job):
        if "actions/checkout" in step.get("uses", ""):
            assert step["with"]["persist-credentials"] is False


def test_only_the_nightly_job_can_write_issues_and_never_on_a_pull_request(workflow):
    nightly = workflow["jobs"]["nightly"]
    assert nightly["permissions"] == {"contents": "read", "issues": "write"}
    assert nightly["if"] == "github.event_name != 'pull_request'"


def test_every_action_is_pinned_to_a_commit(workflow):
    used = [s["uses"] for job in workflow["jobs"].values() for s in steps(job) if "uses" in s]
    assert used
    for reference in used:
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", reference), reference


def test_no_expression_is_expanded_inside_a_script(workflow):
    for job in workflow["jobs"].values():
        for step in steps(job):
            assert "${{" not in step.get("run", ""), step.get("name")


def test_every_job_has_a_time_limit(workflow):
    for job in workflow["jobs"].values():
        assert 0 < job["timeout-minutes"] <= 45


def test_the_drift_job_runs_the_deterministic_check(workflow):
    scripts = [s.get("run", "") for s in steps(workflow["jobs"]["drift"])]
    joined = "\n".join(scripts)
    assert "pqc run engagements/lab/engagement.yaml --only code --no-model" in joined
    assert "pqc drift engagements/lab/engagement.yaml" in joined
    assert "lab/up.sh" not in joined


def test_the_nightly_job_labels_its_issue_and_stops_the_lab(workflow):
    job = workflow["jobs"]["nightly"]
    joined = "\n".join(s.get("run", "") for s in steps(job))
    assert "--label needs-review" in joined
    assert "--assignee" not in joined and "issue close" not in joined
    assert "--fail-on any" in joined
    last = steps(job)[-1]
    assert "lab/down.sh" in last["run"] and last["if"] == "always()"
```

- [ ] **Step 2: Run it to verify it fails**

Run: `uv run pytest tests/test_workflow.py -q`
Expected: FAIL with `FileNotFoundError: .github/workflows/discover.yml` (as a fixture error on each test).

- [ ] **Step 3: Write the workflow**

`.github/workflows/discover.yml`:

```yaml
name: discover

on:
  pull_request:
  schedule:
    - cron: "17 3 * * *"
  workflow_dispatch:

permissions:
  contents: read

concurrency:
  group: discover-${{ github.event_name }}-${{ github.ref }}
  cancel-in-progress: true

env:
  ENGAGEMENT: engagements/lab/engagement.yaml

jobs:
  # The two pull-request jobs run code from the pull request, which may come
  # from a fork. They use no secrets and can only read.
  test:
    if: github.event_name == 'pull_request'
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09 # v5.1.0
        with:
          persist-credentials: false
      - uses: astral-sh/setup-uv@37802adc94f370d6bfd71619e3f0bf239e1f3b78 # v7.6.0
      - name: Install
        run: uv sync --locked
      - name: Unit tests
        run: uv run pytest -q

  drift:
    if: github.event_name == 'pull_request'
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09 # v5.1.0
        with:
          persist-credentials: false
      - uses: astral-sh/setup-uv@37802adc94f370d6bfd71619e3f0bf239e1f3b78 # v7.6.0
      - name: Install
        run: uv sync --locked
      - name: Scan the checkout
        run: uv run pqc run engagements/lab/engagement.yaml --only code --no-model
      - name: Compare with the baseline
        run: uv run pqc drift engagements/lab/engagement.yaml --report drift.md
      - name: Summary
        if: always()
        run: |
          if [ -f drift.md ]; then cat drift.md >> "$GITHUB_STEP_SUMMARY"; fi

  nightly:
    if: github.event_name != 'pull_request'
    runs-on: ubuntu-24.04
    timeout-minutes: 45
    permissions:
      contents: read
      issues: write
    steps:
      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09 # v5.1.0
        with:
          persist-credentials: false
      - uses: astral-sh/setup-uv@37802adc94f370d6bfd71619e3f0bf239e1f3b78 # v7.6.0
      - name: Install
        run: uv sync --locked
      - name: Start the lab
        run: lab/up.sh
      - name: Run every collector
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
        run: |
          export PQC_OPENSSL="$GITHUB_WORKSPACE/lab/openssl-in-docker.sh"
          if [ -n "$ANTHROPIC_API_KEY" ]; then
            uv run pqc run "$ENGAGEMENT"
          else
            uv run pqc run "$ENGAGEMENT" --no-model
          fi
      - name: Score against ground truth
        run: uv run pqc eval "$ENGAGEMENT"
      - name: Compare with the baseline
        id: drift
        run: |
          set +e
          uv run pqc drift "$ENGAGEMENT" --fail-on any --report drift.md
          code=$?
          echo "code=$code" >> "$GITHUB_OUTPUT"
          if [ -f drift.md ]; then cat drift.md >> "$GITHUB_STEP_SUMMARY"; fi
          [ "$code" -le 1 ]
      - name: Report differences for review
        if: steps.drift.outputs.code == '1'
        env:
          GH_TOKEN: ${{ github.token }}
          GH_REPO: ${{ github.repository }}
          TITLE: "PQC drift: the lab differs from its baseline"
        run: |
          gh label create needs-review --color FBCA04 \
            --description "Needs a person to review" --force
          number=$(gh issue list --state open --label needs-review \
            --search "in:title \"$TITLE\"" --json number --jq '.[0].number // empty')
          if [ -n "$number" ]; then
            gh issue comment "$number" --body-file drift.md
          else
            gh issue create --title "$TITLE" --label needs-review --body-file drift.md
          fi
      - name: Keep the outputs
        if: always()
        uses: actions/upload-artifact@330a01c490aca151604b8cf639adc76d48f6c5d4 # v5.0.0
        with:
          name: pqc-out
          path: engagements/lab/out/
          if-no-files-found: ignore
          retention-days: 14
      - name: Stop the lab
        if: always()
        run: lab/down.sh
```

- [ ] **Step 4: Run the test to verify it passes**

Run: `uv run pytest tests/test_workflow.py -q`
Expected: PASS.

Run: `uv run pytest -q`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add .github/workflows/discover.yml tests/test_workflow.py
git commit -m "Add the CI workflow: pull-request drift check and nightly lab run"
```

- [ ] **Step 6: Run the pull-request jobs' commands on Linux**

The workflow has not run on GitHub. This runs the same commands in a Linux container from a clean copy of the committed tree, which is the closest check available before a push. The copy comes from `git archive`, so it tests exactly what was committed in Step 5.

```bash
git archive --format=tar HEAD | docker run --rm -i ghcr.io/astral-sh/uv:python3.12-bookworm-slim sh -c '
  mkdir /work && cd /work && tar -xf - &&
  uv sync --locked &&
  uv run pytest -q &&
  uv run pqc run engagements/lab/engagement.yaml --only code --no-model &&
  uv run pqc drift engagements/lab/engagement.yaml --report drift.md &&
  cat drift.md'
```

Expected: the unit tests pass; the run lists four `code` surfaces `ok`; drift prints `PASS`; the report says no new findings at quantum risk. One finding is listed as no longer found (`repo/directory-client/trust/directory.pem#cert-0`): that file is exported by the lab at startup and is not in a checkout. This is expected and does not fail the check.

If a unit test fails only on Linux, fix the code or the test (a platform assumption is a bug), with a failing-test-first cycle, commit the fix, and record a ruling.

---

## Exit check

- `tests/test_drift_cli.py::test_a_pull_request_adding_an_rsa_certificate_fails_the_check` passes.
- On the real lab engagement, adding an RSA certificate under `lab/repos/payments/` makes `pqc drift` exit 1 and name it (Task 3, Step 5).
- `uv run pytest -q`, `uv run pytest -m lab -q` pass.
- The pull-request commands pass in a Linux container (Task 4, Step 5).
- Not shown by this plan: the workflow running on GitHub. That needs a push, which is the user's decision.
