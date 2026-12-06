# Step 8: Declared Asset Facts, Commitments, Quick Wins and a Signature Track — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Move the tool from "what cryptography do we have" to "who has committed to change what, by when": the client can declare what the tool cannot observe about an asset, every backlog item can carry an owner, a migration path and a date, and the report separates quick wins from the slower signature and PKI track.

**Architecture:** One new key in the engagement file (`assets`), applied by the engine exactly as declared exposure is today. One new side file (`commitments.yaml`, beside `accepted.yaml`) read by a new module `pqc/commitments.py` that marks findings. Three new report sections built by code from the findings. Blueprint text for the two outcomes that are not code (functional verification, supplier register).

**Tech Stack:** Python 3.12, pydantic, PyYAML, pytest. Run everything with `export VIRTUAL_ENV=` first, then `uv run …`.

**Spec:** There is no separate spec for step 8. The authority is this Goal, the "What the check found" section below, and the conventions of `docs/superpowers/specs/2026-12-05-pqc-discovery-accelerator-design.md`.

## What the check found

The user supplied six outcomes for accelerating PQC readiness. Checked against the code on `master` at `aa4a9ed`:

| Outcome | Today | Gap this step closes |
| --- | --- | --- |
| 1. Inventory, and where it protects sensitive data | `Engagement.exposure` is the only fact a client can declare. Owner, data class, shelf life and changeability come only from the model's enrichment of a repository, so with the model off every ranking rests on policy defaults. | `assets:` in the engagement file declares owner, data class, shelf life and changeability for any location prefix. |
| 2. Hybrid key exchange on priority connections, easy wins first | `hndl` ranks first; effort is a separate axis. | No view of "high risk and cheap to change". A "Quick wins" section; configuration-file findings are marked as configuration changes. |
| 3. Signatures, PKI and identity as a separate track | One ranked list. | A "Signatures, certificates and identity" section listing that track on its own. |
| 4. Every legacy dependency has an owner, a migration path and a retirement date | Owner sometimes; remediation patterns only in the blueprint; no date anywhere. | `commitments.yaml` records all three per finding; the report shows who has committed, what is overdue and what has no commitment. |
| 5. Verify that migration preserves function, isolation, availability, recovery | Each remediation pattern has a "Verify" line about the cryptography. Nothing on the system still working. | Blueprint text only (playbook phase 5). |
| 6. Press suppliers for timelines | A `vendor-controlled` pattern and "Questions for every supplier". | Blueprint text only: a supplier register template. |

Deliberately not in this step: failing a CI job on an overdue commitment; teaching the kickoff skill the `assets` key (the skill is at its word limit and needs its own evals); an identity-provider collector.

## Global Constraints

- Declared facts follow the rule declared exposure already follows: they fill a field only when it is `unknown`. A value a collector set is never overridden, and the model's enrichment (which also fills only unknowns) therefore never overrides a declaration.
- Text from the engagement file, `accepted.yaml` and `commitments.yaml` is outside text: one printable line, length-limited, and escaped with `report.inert` wherever it is printed.
- A side file that is missing or has no entries means "none". A malformed one stops `pqc run` with one line and exit code 2 before anything is contacted.
- A committed finding stays in the backlog and in every output. A commitment changes only what the report and issue drafts say.
- The finding id formula does not change. No baseline changes in this step.
- `pqc run` exit codes do not change: an overdue commitment is reported, not failed.
- A migration path is one of the remediation pattern slugs in `blueprint/remediation-patterns.md`.
- No client data in this repo. Commit messages carry no AI attribution lines.
- Do not merge to `master` or push without the user's explicit confirmation.

## Review Focus

1. **A declaration that disagrees with a collector or with a more specific declaration.** Expected: the collector's value stands; the longest matching prefix wins field by field; the finding's sources say where each value came from.
2. **Hostile or odd `assets` entries** (an owner with markup or a newline, a boolean or negative shelf life, an empty entry, a prefix that matches nothing). Expected: rejected at load with a readable message, except an unmatched prefix, which `pqc validate` cannot know and a run leaves silent.
3. **A commitment for a finding the run did not find.** Expected: noted only when that finding's collector ran, and worded so the reader knows it may simply have been fixed.
4. **A commitment whose date has passed, and one dated today.** Expected: past is overdue; today is not.
5. **A finding that is both accepted and committed, and one that triage renamed.** Expected: the accepted one is out of the backlog and not counted as an open commitment; the renamed one is matched by its original id.
6. **A malformed `commitments.yaml`** (unreadable, deeply nested, alias bomb, duplicate id, unknown path, a datetime instead of a date). Expected: one line, exit code 2, no traceback, nothing contacted — the same behaviour `accepted.yaml` has.
7. **Reports for engagements with no side files and no `assets`.** Expected: nothing about them is worse than before; the new sections appear only when they have content, except the commitments line, which says how many backlog items have none.

---

### Task 1: Declared asset facts

**Files:**
- Modify: `pqc/engagement.py` (new `AssetFacts`, `Engagement.assets`, `Engagement.declared_facts`), `pqc/engine.py` (apply after declared exposure), `pqc/cli.py` (`_cmd_validate` prints them)
- Test: `tests/test_engagement.py`, `tests/test_engine.py`, `tests/test_cli.py`, `tests/test_enrich.py`

**Interfaces:**
- Produces:
  - `pqc.engagement.DATA_CLASSES: tuple[str, ...]`, `CHANGEABILITY: tuple[str, ...]` (the same values `pqc/enrich.py` defines).
  - `Engagement.assets: dict[str, AssetFacts]` — key is a location prefix, as for `exposure`.
  - `Engagement.declared_facts(location: str) -> dict` — keys among `owner`, `data_class`, `shelf_life_years`, `changeability`; only the declared ones.
  - Engine: each declared fact fills its `enrichment` field when that field is `"unknown"`, and appends `"engagement.yaml assets: <field>"` to `enrichment.sources`.

```yaml
assets:
  "repo/payments":
    owner: "@team-payments"
    data_class: customer        # customer | employee | financial | credentials | internal | public
    shelf_life_years: 7
    changeability: own          # own | configuration | vendor | hardware
  "tls/localhost:8443":
    changeability: configuration
```

- [ ] **Step 1: Write the failing tests**

Append to `tests/test_engagement.py`:

```python
def test_declared_facts_merge_by_prefix_and_the_longest_wins(tmp_path):
    eng = load_engagement(write(tmp_path, assets={
        "repo": {"owner": "platform", "changeability": "own"},
        "repo/payments": {"owner": "@team-payments", "data_class": "customer",
                          "shelf_life_years": 7},
    }))
    assert eng.declared_facts("repo/payments/keys.py#rsa-keygen-1") == {
        "owner": "@team-payments", "changeability": "own", "data_class": "customer",
        "shelf_life_years": 7}
    assert eng.declared_facts("repo/auth/tokens.js#jwt-sign-alg-1") == {
        "owner": "platform", "changeability": "own"}
    assert eng.declared_facts("repo/paymentsx/a.py#x-1") == {
        "owner": "platform", "changeability": "own"}
    assert eng.declared_facts("tls/a:443/key-exchange") == {}


@pytest.mark.parametrize(
    "facts,message",
    [({}, "at least one"),
     ({"owner": "a\nb"}, "one line"),
     ({"owner": ""}, "owner"),
     ({"owner": "x" * 101}, "owner"),
     ({"data_class": "secret"}, "data_class"),
     ({"shelf_life_years": -1}, "shelf_life_years"),
     ({"shelf_life_years": True}, "shelf_life_years"),
     ({"shelf_life_years": "seven"}, "shelf_life_years"),
     ({"changeability": "easy"}, "changeability"),
     ({"exposure": "internet"}, "exposure")],
)
def test_an_asset_declaration_that_is_not_well_formed_is_refused(tmp_path, facts, message):
    with pytest.raises(EngagementError, match=message):
        load_engagement(write(tmp_path, assets={"repo/payments": facts}))
```

Append to `tests/test_engine.py`:

```python
def declared_engagement(assets, exposure=None):
    return Engagement.model_validate(
        {
            "name": "lab", "tier": "small", "policy_profile": "nist", "model_mode": "off",
            "scope": {"tls": ["a:1", "b:2"]}, "collectors": ["fake"], "assets": assets,
            "exposure": exposure or {},
        }
    )


def test_declared_facts_fill_what_is_unknown_and_say_where_they_came_from(policy, fake):
    fake()
    result = run(declared_engagement(
        {"tls/a:1": {"owner": "platform", "shelf_life_years": 7,
                     "changeability": "configuration", "data_class": "customer"}},
        exposure={"tls/a:1": "internet"}), policy, now=NOW)
    by_name = {f.asset.name: f.enrichment for f in result.findings}
    a = by_name["a:1"]
    assert (a.owner, a.shelf_life_years, a.changeability, a.data_class, a.exposure) == (
        "platform", 7, "configuration", "customer", "internet")
    assert a.sources == [
        "engagement.yaml exposure", "engagement.yaml assets: owner",
        "engagement.yaml assets: data_class", "engagement.yaml assets: shelf_life_years",
        "engagement.yaml assets: changeability"]
    assert by_name["b:2"].owner == "unknown" and by_name["b:2"].sources == []


def test_a_fact_set_by_a_collector_is_not_overridden_by_a_declaration(policy, fake):
    fake(make=lambda t: [draft(t, enrichment={"changeability": "vendor",
                                              "sources": ["collector"]})])
    result = run(declared_engagement(
        {"tls": {"changeability": "configuration", "owner": "platform"}}), policy, now=NOW)
    for finding in result.findings:
        assert finding.enrichment.changeability == "vendor"
        assert finding.enrichment.owner == "platform"
        assert finding.enrichment.sources == ["collector", "engagement.yaml assets: owner"]


def test_a_declared_shelf_life_and_changeability_are_not_assumed_when_scoring(policy, fake):
    from pqc.scoring import score_findings

    fake()
    result = run(declared_engagement(
        {"tls/a:1": {"shelf_life_years": 7, "changeability": "configuration"}},
        exposure={"tls": "internet"}), policy, now=NOW)
    by_name = {f.asset.name: f for f in score_findings(result.findings, policy)}
    assert by_name["a:1"].score_detail.assumed == []
    assert by_name["a:1"].score_detail.effort == "low"
    assert set(by_name["b:2"].score_detail.assumed) >= {"changeability"}
```

(The last test assumes the fake collector's default draft is a classical key exchange or a certificate. If `by_name["a:1"].score_detail.assumed` still lists `lifetime`, the draft is a certificate with no dates: assert that `shelf_life_years` and `changeability` are absent from `assumed` instead of asserting an empty list.)

Append to `tests/test_enrich.py`:

```python
def test_the_engagement_file_accepts_the_same_values_enrichment_does():
    from pqc import engagement, enrich

    assert engagement.DATA_CLASSES == enrich.DATA_CLASSES
    assert engagement.CHANGEABILITY == enrich.CHANGEABILITY
```

Append to `tests/test_cli.py`:

```python
def test_validate_prints_what_the_engagement_declares_about_assets(tmp_path, capsys):
    path = write_engagement(tmp_path, collectors=["tls"], assets={
        "tls/a:1": {"owner": "platform", "shelf_life_years": 7}})
    assert main(["validate", str(path)]) == 0
    out = capsys.readouterr().out
    assert "declared for tls/a:1: owner platform, shelf_life_years 7" in out
```

- [ ] **Step 2: Run them and see them fail**

Run: `uv run pytest tests/test_engagement.py tests/test_engine.py tests/test_cli.py tests/test_enrich.py -q -k "declared or declaration or asset or same_values"`
Expected: FAIL — `assets` is an unknown key of the engagement file (`Extra inputs are not permitted`), and `pqc.engagement` has no `DATA_CLASSES`.

- [ ] **Step 3: The engagement model**

In `pqc/engagement.py`, make sure `Annotated` and `get_args` are imported from `typing` and `model_validator`, `field_validator` from pydantic, then add above `class Engagement`:

```python
DataClass = Literal["customer", "employee", "financial", "credentials", "internal", "public"]
Changeability = Literal["own", "configuration", "vendor", "hardware"]
DATA_CLASSES = get_args(DataClass)
CHANGEABILITY = get_args(Changeability)


class AssetFacts(BaseModel):
    """What the client states about an asset and no collector can observe."""

    model_config = ConfigDict(extra="forbid")

    owner: Optional[str] = Field(default=None, min_length=1, max_length=100)
    data_class: Optional[DataClass] = None
    shelf_life_years: Optional[Annotated[int, Field(strict=True, ge=0, le=100)]] = None
    changeability: Optional[Changeability] = None

    @field_validator("owner")
    @classmethod
    def _one_printable_line(cls, value: Optional[str]) -> Optional[str]:
        if value is not None and not value.isprintable():
            raise ValueError("owner must be one line of printable text")
        return value

    @model_validator(mode="after")
    def _says_something(self) -> "AssetFacts":
        if not self.model_dump(exclude_none=True):
            raise ValueError("an assets entry declares at least one of owner, data_class, "
                             "shelf_life_years, changeability")
        return self
```

In `class Engagement`, after the `exposure` field:

```python
    assets: dict[str, AssetFacts] = Field(default_factory=dict)
```

and after `declared_exposure`:

```python
    def declared_facts(self, location: str) -> dict:
        """What the engagement file declares for a location. Every matching
        prefix contributes; a longer prefix overrides a shorter one."""
        matching = [
            prefix for prefix in self.assets
            if location == prefix.rstrip("/") or location.startswith(prefix.rstrip("/") + "/")
        ]
        facts: dict = {}
        for prefix in sorted(matching, key=lambda p: len(p.rstrip("/"))):
            facts.update(self.assets[prefix].model_dump(exclude_none=True))
        return facts
```

- [ ] **Step 4: The engine and validate**

In `pqc/engine.py`, after the three lines that apply declared exposure:

```python
                for name, value in engagement.declared_facts(finding.asset.location).items():
                    if getattr(finding.enrichment, name) == "unknown":
                        setattr(finding.enrichment, name, value)
                        finding.enrichment.sources.append(f"engagement.yaml assets: {name}")
```

`declared_facts` returns its keys in the order shorter prefixes declared them; the test expects `owner, data_class, shelf_life_years, changeability` for a single entry, which is the model's field order.

In `pqc/cli.py` `_cmd_validate`, after the loop that prints declared exposure:

```python
    for location, facts in engagement.assets.items():
        said = ", ".join(f"{name} {plain(value)}"
                         for name, value in facts.model_dump(exclude_none=True).items())
        print(f"declared for {plain(location)}: {said}")
```

- [ ] **Step 5: Run the tests, then the suite**

Run: `uv run pytest tests/test_engagement.py tests/test_engine.py tests/test_cli.py tests/test_enrich.py -q`
Expected: all pass.

Run: `uv run pytest -q`
Expected: all pass (795 before this task).

- [ ] **Step 6: Commit**

```bash
git add pqc tests
git commit -m "Engagement file can declare an asset's owner, data class, shelf life and changeability"
```

---

### Task 2: Commitments

**Files:**
- Create: `pqc/commitments.py`, `tests/test_commitments.py`
- Modify: `pqc/accept.py` (extract the file reader so both side files share it), `pqc/finding.py` (`Committed`, `Finding.commitment`), `schema/finding.schema.json` (regenerated), `pqc/assess.py` (`commitments=` parameter), `pqc/report.py` (section, issue-draft line), `pqc/cli.py` (`_cmd_run` loads it; `_cmd_validate` checks and counts both side files)
- Test: `tests/test_report.py`, `tests/test_cli.py`, `tests/test_blueprint.py`

**Interfaces:**
- Consumes: `pqc.accept.load_accepted`, `AcceptError`; `assess(..., accepted=, today=, examined=)`.
- Produces:
  - `pqc.accept.read_side_file(path: Path, name: str) -> Optional[object]` — parsed YAML; `None` when the file is absent or empty; raises `AcceptError`.
  - `pqc.accept.first_problem(exc: ValidationError) -> str`.
  - `pqc.commitments.PATHS: tuple[str, ...]` — the remediation pattern slugs.
  - `pqc.commitments.Commitment` (pydantic): `finding: str`, `owner: str`, `path: str`, `by: date`.
  - `pqc.commitments.load_commitments(path: Path) -> list[Commitment]` — raises `AcceptError`.
  - `pqc.commitments.apply(findings, commitments, today: date, examined: set[str]) -> tuple[list[Finding], list[str]]`.
  - `Finding.commitment: Optional[Committed]` with `owner: str`, `path: str`, `by: str` (ISO date), `overdue: bool`.
  - `assess(..., commitments=())`.
- The file: `commitments.yaml` in the same directory as the engagement file.

```yaml
commitments:
  - finding: tls:0123456789ab
    owner: platform team
    path: tls-key-exchange      # a pattern from blueprint/remediation-patterns.md
    by: 2027-03-31              # the day this cryptography is to be gone
```

- [ ] **Step 1: Write the failing tests**

Create `tests/test_commitments.py`:

```python
from datetime import date

import pytest

from pqc.accept import AcceptError
from pqc.commitments import PATHS, Commitment, apply, load_commitments
from pqc.finding import Finding
from pqc.policy import load_policy
from pqc.scoring import score_findings
from tests.helpers import finding_dict

TODAY = date(2026, 12, 6)


def findings(*records):
    return score_findings([Finding.model_validate(r) for r in records], load_policy("nist"))


def kex(location="tls/a:443/key-exchange"):
    return finding_dict(
        location=location, function="key_exchange", algorithm="X25519", key_size=None,
        quantum_risk="hndl", policy_rule="nist/classical-key-establishment",
        asset_type="tls_endpoint",
    )


def commitment(record, **over):
    return Commitment.model_validate(
        {"finding": record["id"], "owner": "platform team", "path": "tls-key-exchange",
         "by": "2027-03-31", **over})


def write(tmp_path, text):
    path = tmp_path / "commitments.yaml"
    path.write_text(text)
    return path


@pytest.mark.parametrize("text", [None, "", "# none yet\n", "commitments:\n",
                                  "commitments: []\n"])
def test_no_file_or_no_entries_means_no_commitments(tmp_path, text):
    path = tmp_path / "commitments.yaml"
    if text is not None:
        path.write_text(text)
    assert load_commitments(path) == []


def test_the_file_lists_a_finding_an_owner_a_path_and_a_date(tmp_path):
    path = write(tmp_path, (
        "commitments:\n  - finding: tls:0123456789ab\n    owner: platform team\n"
        "    path: tls-key-exchange\n    by: 2027-03-31\n"))
    (entry,) = load_commitments(path)
    assert (entry.finding, entry.owner, entry.path, entry.by) == (
        "tls:0123456789ab", "platform team", "tls-key-exchange", date(2027, 3, 31))


ENTRY = "finding: 'tls:0123456789ab', owner: ops, path: tls-key-exchange, by: 2027-03-31"


@pytest.mark.parametrize(
    "text",
    ["- finding: tls:0123456789ab\n",
     "commitments:\n  - {" + ENTRY.replace("tls:0123456789ab", "nope") + "}\n",
     "commitments:\n  - {" + ENTRY.replace("tls-key-exchange", "rewrite-it") + "}\n",
     "commitments:\n  - {" + ENTRY.replace("2027-03-31", "next year") + "}\n",
     "commitments:\n  - {" + ENTRY.replace("2027-03-31", "2027-03-31T10:30:00") + "}\n",
     "commitments:\n  - {" + ENTRY.replace("owner: ops", "owner: \"a\\nb\"") + "}\n",
     "commitments:\n  - {" + ENTRY.replace(", owner: ops", "") + "}\n",
     "commitments:\n  - {" + ENTRY + ", note: x}\n",
     "commitments:\n  - {" + ENTRY + "}\n  - {" + ENTRY + "}\n",
     "commitments: " + "[" * 5000 + "]" * 5000 + "\n",
     "commitments: [\n"],
)
def test_a_file_that_is_not_well_formed_is_refused_in_one_line(tmp_path, text):
    with pytest.raises(AcceptError) as error:
        load_commitments(write(tmp_path, text))
    assert "commitments.yaml" in str(error.value) and len(str(error.value)) < 600
    assert "\n" not in str(error.value)


def test_a_committed_finding_is_marked_and_keeps_its_score():
    (finding,) = findings(kex())
    out, notes = apply([finding], [commitment(kex())], TODAY, {"tls"})
    assert notes == []
    mark = out[0].commitment
    assert (mark.owner, mark.path, mark.by, mark.overdue) == (
        "platform team", "tls-key-exchange", "2027-03-31", False)
    assert out[0].model_copy(update={"commitment": None}) == finding


def test_a_commitment_is_overdue_the_day_after_its_date():
    (finding,) = findings(kex())
    due_today, quiet = apply([finding], [commitment(kex(), by="2026-12-06")], TODAY, {"tls"})
    late, notes = apply([finding], [commitment(kex(), by="2026-12-05")], TODAY, {"tls"})
    assert due_today[0].commitment.overdue is False and quiet == []
    assert late[0].commitment.overdue is True
    assert notes == [f"1 commitment is past its date: {finding.id}"]


def test_a_commitment_the_run_did_not_find_is_noted_as_possibly_fixed():
    (finding,) = findings(kex())
    gone = Commitment(finding="tls:0123456789ab", owner="ops", path="tls-key-exchange",
                      by=date(2027, 1, 1))
    _, quiet = apply([finding], [gone], TODAY, {"code"})
    _, noted = apply([finding], [gone], TODAY, {"tls"})
    assert quiet == []
    assert noted == ["commitments.yaml names tls:0123456789ab, which this run did not find; "
                     "if it was fixed, remove the entry"]


def test_a_finding_triage_renamed_is_committed_under_its_original_id():
    record = kex()
    renamed = finding_dict(
        location="tls/a:443/key-exchange", function="key_exchange", algorithm="ECDH",
        key_size=None, quantum_risk="hndl", policy_rule="nist/classical-key-establishment",
        asset_type="tls_endpoint",
        triage={"verdict": "true_positive", "original_id": record["id"],
                "original_algorithm": "X25519"},
    )
    out, notes = apply(findings(renamed), [commitment(record)], TODAY, {"tls"})
    assert out[0].commitment is not None and notes == []
```

Append to `tests/test_blueprint.py`:

```python
def test_a_commitment_path_is_a_remediation_pattern():
    from pqc.commitments import PATHS

    assert list(PATHS) == PATTERNS
```

Append to `tests/test_report.py`:

```python
def committed(record, by="2027-03-31", overdue=False, owner="platform team"):
    return {**record, "commitment": {"owner": owner, "path": "tls-key-exchange",
                                     "by": by, "overdue": overdue}}


def test_the_report_says_who_has_committed_to_what_by_when():
    findings = scored(committed(kex()), cert())
    text = report(findings)
    section = text[text.index("## Commitments"):].split("\n## ")[0]
    assert "1 of 2 backlog items have an owner, a migration path and a date." in section
    assert "| 2027-03-31 | platform team | `tls-key-exchange` | `tls/a:443/key-exchange` |" in section
    assert "overdue" not in section
    assert "No commitment yet, highest ranked first: `tls/a:443/cert/0`" in section


def test_an_overdue_commitment_is_marked_and_counted():
    findings = scored(committed(kex(), by="2026-11-30", overdue=True))
    section = report(findings).split("## Commitments")[1].split("\n## ")[0]
    assert "1 of 1 backlog items have an owner, a migration path and a date. 1 is past its date." in section
    assert "| 2026-11-30 | platform team | `tls-key-exchange` | `tls/a:443/key-exchange` |" in section
    assert "| **overdue** |" in section


def test_a_backlog_with_no_commitments_says_so_and_points_at_the_file():
    section = report(scored(kex())).split("## Commitments")[1].split("\n## ")[0]
    assert "0 of 1 backlog items have an owner, a migration path and a date." in section
    assert "`commitments.yaml`" in section
    assert "## Commitments" not in report(scored(hybrid()))


def test_an_accepted_finding_is_not_an_open_commitment():
    record = committed(accepted_md5())
    text = report(scored(record, kex()))
    section = text.split("## Commitments")[1].split("\n## ")[0]
    assert "0 of 1 backlog items" in section and "cache.py" not in section


def test_a_commitment_owner_cannot_add_markup_and_an_issue_draft_carries_it():
    findings = scored(committed(kex(), owner="<b>ops</b> [x](http://evil.example)"))
    assert "<b>" not in report(findings) and "[x](http" not in report(findings)
    (issue,) = draft_issues(scored(committed(kex()))).values()
    assert "**Committed:** platform team, path `tls-key-exchange`, by 2027-03-31" in issue
```

Append to `tests/test_cli.py`:

```python
def test_run_applies_the_commitments_file_beside_the_engagement(tmp_path, fake):
    fake()
    path = write_engagement(tmp_path)
    assert main(["run", str(path)]) == 0
    first, _ = json.loads((tmp_path / "out" / "findings.json").read_text())
    (tmp_path / "commitments.yaml").write_text(yaml.safe_dump({"commitments": [
        {"finding": first["id"], "owner": "ops", "path": "certificate", "by": "2020-01-01"}]}))
    assert main(["run", str(path)]) == 0
    findings = json.loads((tmp_path / "out" / "findings.json").read_text())
    assert [f["commitment"] is not None for f in findings] == [True, False]
    assert findings[0]["commitment"]["overdue"] is True
    text = (tmp_path / "out" / "report.md").read_text()
    assert "| **overdue** |" in text and "1 commitment is past its date" in text


def test_a_bad_commitments_file_stops_the_run_before_anything_is_contacted(tmp_path, capsys, monkeypatch):
    from pqc import cli

    path = write_engagement(tmp_path, collectors=["tls"])
    (tmp_path / "commitments.yaml").write_text("commitments:\n  - finding: nope\n")
    monkeypatch.setattr(cli, "run", lambda *a, **k: pytest.fail("the run started"))
    assert cli.main(["run", str(path)]) == 2
    assert "commitments.yaml" in capsys.readouterr().err


def test_validate_checks_and_counts_the_side_files(tmp_path, capsys):
    path = write_engagement(tmp_path, collectors=["tls"])
    (tmp_path / "accepted.yaml").write_text(yaml.safe_dump({"accepted": [
        {"finding": "tls:0123456789ab", "reason": "Decommissioned in March.", "by": "ops"}]}))
    (tmp_path / "commitments.yaml").write_text(yaml.safe_dump({"commitments": [
        {"finding": "tls:0123456789ac", "owner": "ops", "path": "certificate",
         "by": "2027-01-01"}]}))
    assert main(["validate", str(path)]) == 0
    out = capsys.readouterr().out
    assert "accepted.yaml: 1 finding accepted" in out
    assert "commitments.yaml: 1 commitment" in out
    (tmp_path / "commitments.yaml").write_text("commitments:\n  - finding: nope\n")
    assert main(["validate", str(path)]) == 2
    assert "commitments.yaml" in capsys.readouterr().err
```

- [ ] **Step 2: Run them and see them fail**

Run: `uv run pytest tests/test_commitments.py tests/test_report.py tests/test_cli.py tests/test_blueprint.py -q`
Expected: a collection error for `tests/test_commitments.py` (`No module named 'pqc.commitments'`); the report tests fail on the unknown `commitment` field; the CLI tests fail.

- [ ] **Step 3: Share the side-file reader**

In `pqc/accept.py`, replace the body of `load_accepted` up to the duplicate check with two helpers and a short loader. The module then reads:

```python
def read_side_file(path: Path, name: str) -> Optional[object]:
    """Parsed YAML of a file kept beside the engagement file. None when the
    file is absent, empty, or holds its heading with no entries."""
    path = Path(path)
    if not path.is_file():
        return None
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            raise AcceptError(f"{name} at {path} is larger than {MAX_FILE_BYTES} bytes")
        data = yaml.safe_load(path.read_text())
    except (yaml.YAMLError, UnicodeDecodeError, OSError, RecursionError) as exc:
        raise AcceptError(f"{name} at {path} could not be read: {type(exc).__name__}") from None
    if isinstance(data, dict) and len(data) == 1 and next(iter(data.values())) is None:
        return None
    return data


def first_problem(exc: ValidationError) -> str:
    """The first validation problem, without the input: it can be huge, and it
    is outside text."""
    first = exc.errors(include_input=False, include_url=False)[0]
    where = ".".join(str(part) for part in first["loc"]) or "the file"
    return f"{where}: {first['msg']}".replace("\n", " ")[:400]


def load_accepted(path: Path) -> list[Acceptance]:
    data = read_side_file(path, "accepted.yaml")
    if data is None:
        return []
    try:
        entries = _File.model_validate(data).accepted
    except ValidationError as exc:
        raise AcceptError(f"accepted.yaml at {path} is invalid: {first_problem(exc)}") from None
    seen: set[str] = set()
    for entry in entries:
        if entry.finding in seen:
            raise AcceptError(f"accepted.yaml at {path} lists {entry.finding} twice")
        seen.add(entry.finding)
    return entries
```

Run: `uv run pytest tests/test_accept.py -q`
Expected: all pass (the refactor changes no behaviour the tests name).

- [ ] **Step 4: The finding block**

In `pqc/finding.py`, after the `Accepted` class:

```python
class Committed(_Strict):
    """Someone has committed to change this: who, by which remediation
    pattern, and by when."""

    owner: str = Field(min_length=1)
    path: str = Field(min_length=1)
    by: str = Field(min_length=1)
    overdue: bool = False
```

and in `Finding`, after the `accepted` field:

```python
    commitment: Optional[Committed] = None
```

Regenerate the schema: `uv run python -m pqc.finding > schema/finding.schema.json`

- [ ] **Step 5: Write `pqc/commitments.py`**

```python
"""Commitments: for a finding, who will change it, by which remediation
pattern, and by when. The file sits beside the engagement file. A committed
finding stays in the backlog; the report says who owns it and what is late."""
from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from pqc.accept import AcceptError, first_problem, read_side_file
from pqc.finding import Committed, Finding

# The remediation patterns in blueprint/remediation-patterns.md.
PATHS = ("tls-key-exchange", "certificate", "code-key-generation", "code-signing",
         "library-upgrade", "directory-trust", "vendor-controlled", "needs-triage")


class Commitment(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding: str = Field(pattern=r"^[a-z0-9]+:[0-9a-f]{12}$")
    owner: str = Field(min_length=1, max_length=100)
    path: Literal[PATHS]
    by: date

    @field_validator("owner")
    @classmethod
    def _one_printable_line(cls, value: str) -> str:
        if not value.isprintable():
            raise ValueError("must be one line of printable text")
        return value


class _File(BaseModel):
    model_config = ConfigDict(extra="forbid")

    commitments: list[Commitment] = Field(default_factory=list)


def load_commitments(path: Path) -> list[Commitment]:
    data = read_side_file(path, "commitments.yaml")
    if data is None:
        return []
    try:
        entries = _File.model_validate(data).commitments
    except ValidationError as exc:
        raise AcceptError(
            f"commitments.yaml at {path} is invalid: {first_problem(exc)}") from None
    seen: set[str] = set()
    for entry in entries:
        if entry.finding in seen:
            raise AcceptError(f"commitments.yaml at {path} lists {entry.finding} twice")
        seen.add(entry.finding)
    return entries


def apply(findings: list[Finding], commitments: list[Commitment], today: date,
          examined: set[str]) -> tuple[list[Finding], list[str]]:
    """Mark the committed findings. Returns the findings and notes for the report.

    A finding triage renamed is matched by its original id too. A commitment is
    overdue from the day after its date. One that matches nothing is noted only
    when its collector ran: it may simply have been fixed.
    """
    by_id = {entry.finding: entry for entry in commitments}
    used: set[str] = set()
    late: list[str] = []
    out: list[Finding] = []
    for finding in findings:
        entry = by_id.get(finding.id)
        if entry is None and finding.triage is not None:
            entry = by_id.get(finding.triage.original_id)
        if entry is None:
            out.append(finding)
            continue
        used.add(entry.finding)
        overdue = entry.by < today
        if overdue:
            late.append(finding.id)
        out.append(finding.model_copy(update={"commitment": Committed(
            owner=entry.owner, path=entry.path, by=entry.by.isoformat(), overdue=overdue)}))
    notes: list[str] = []
    if late:
        noun = "commitment is" if len(late) == 1 else "commitments are"
        notes.append(f"{len(late)} {noun} past {'its' if len(late) == 1 else 'their'} date: "
                     + ", ".join(late))
    for entry in commitments:
        if entry.finding not in used and entry.finding.split(":")[0] in examined:
            notes.append(f"commitments.yaml names {entry.finding}, which this run did not "
                         "find; if it was fixed, remove the entry")
    return out, notes
```

If pydantic rejects `Literal[PATHS]` with a tuple, write `Literal[*PATHS]`.

- [ ] **Step 6: Assess, report and CLI**

In `pqc/assess.py`, import `from pqc import commitments as commit`, add `commitments=()` to the keyword parameters after `accepted=()`, and after the acceptance step:

```python
    if commitments:
        scored, more = commit.apply(scored, list(commitments), today or date.today(),
                                    set(examined))
        notes += more
```

In `pqc/report.py` `build_report`, insert before the `if assumed:` block:

```python
    if ranked:
        held = sorted((f for f in ranked if f.commitment is not None),
                      key=lambda f: (f.commitment.by, f.id))
        late = sum(1 for f in held if f.commitment.overdue)
        line = (f"{len(held)} of {len(ranked)} backlog items have an owner, a migration "
                "path and a date.")
        if late:
            line += f" {late} {'is' if late == 1 else 'are'} past {'its' if late == 1 else 'their'} date."
        lines += ["", "## Commitments", "", line]
        if held:
            lines += ["", "| By | Owner | Path | Asset | Finding | |",
                      "| --- | --- | --- | --- | --- | --- |"]
            for f in held:
                lines.append(
                    f"| {_cell(f.commitment.by)} | {_cell(f.commitment.owner)} | "
                    f"`{_cell(f.commitment.path)}` | `{_cell(f.asset.location)}` | `{f.id}` | "
                    f"{'**overdue**' if f.commitment.overdue else ''} |")
        open_items = [f for f in ranked if f.commitment is None]
        if not held:
            lines += ["", "Record each one in `commitments.yaml`, beside the engagement file."]
        elif open_items:
            shown_open = ", ".join(f"`{_cell(f.asset.location)}`" for f in open_items[:5])
            lines += ["", f"No commitment yet, highest ranked first: {shown_open}"
                      + (f", and {len(open_items) - 5} more." if len(open_items) > 5 else ".")]
```

In `draft_issues`, after the line that appends `**Evidence:**`:

```python
        if f.commitment is not None:
            lines.append(f"**Committed:** {_cell(f.commitment.owner)}, path "
                         f"`{_cell(f.commitment.path)}`, by {_cell(f.commitment.by)}"
                         + (" (overdue)" if f.commitment.overdue else ""))
```

In `pqc/cli.py`: import `from pqc.commitments import load_commitments`. In `_cmd_run`, after `acceptances = load_accepted(...)`:

```python
        pledges = load_commitments(Path(args.engagement).parent / "commitments.yaml")
```

and extend `marking`:

```python
    marking = {"accepted": acceptances, "commitments": pledges, "examined": examined}
```

In `_cmd_validate`, load both files inside the existing `try` (add `AcceptError` to its `except`):

```python
        beside = Path(args.engagement).parent
        acceptances = load_accepted(beside / "accepted.yaml")
        pledges = load_commitments(beside / "commitments.yaml")
```

and before the model line print:

```python
    if acceptances:
        print(f"accepted.yaml: {len(acceptances)} finding{'s' if len(acceptances) != 1 else ''} "
              "accepted and held out of the backlog")
    if pledges:
        print(f"commitments.yaml: {len(pledges)} commitment{'s' if len(pledges) != 1 else ''}")
```

- [ ] **Step 7: Run the tests, then the suite**

Run: `uv run pytest tests/test_commitments.py tests/test_accept.py tests/test_report.py tests/test_cli.py tests/test_blueprint.py tests/test_finding.py -q`
Expected: all pass.

Run: `uv run pytest -q`
Expected: all pass. An existing report test that compares a whole section may now see the "Commitments" section after "Ranked backlog"; if one fails for that reason alone, update what it expects and record a ruling.

- [ ] **Step 8: Commit**

```bash
git add pqc schema tests
git commit -m "Commitments: commitments.yaml records an owner, a migration path and a date for a finding"
```

---

### Task 3: Quick wins and the signature track

**Files:**
- Modify: `pqc/report.py` (two sections), `pqc/collectors/code.py` (`scan_config_files` marks its findings as configuration changes)
- Test: `tests/test_report.py`, `tests/test_code_collector.py`

**Interfaces:**
- Consumes: `score_detail.effort`, `score_detail.assumed`, `Finding.certificate`.
- Produces: report sections "Quick wins" and "Signatures, certificates and identity"; every draft from `scan_config_files` carries `enrichment: {"changeability": "configuration", "sources": ["changeability: a configuration file"]}`.

A quick win is a backlog item whose risk is `hndl`, whose effort is `low`, and whose changeability was known (not assumed). Under the policy, `low` effort means a configuration change.

- [ ] **Step 1: Write the failing tests**

Append to `tests/test_report.py`:

```python
def test_quick_wins_are_classical_key_exchange_a_configuration_change_can_fix():
    easy = kex(exposure="internet", changeability="configuration")
    hard = kex(location="tls/b:443/key-exchange", exposure="internet", changeability="vendor")
    unknown = kex(location="tls/c:443/key-exchange", exposure="internet")
    text = report(scored(easy, hard, unknown, cert()))
    section = text.split("## Quick wins")[1].split("\n## ")[0]
    assert "`tls/a:443/key-exchange`" in section
    assert "tls/b:443" not in section and "tls/c:443" not in section and "cert/0" not in section
    assert "## Quick wins" not in report(scored(hard, cert()))


def test_signatures_and_certificates_are_listed_as_their_own_track():
    text = report(scored(kex(), cert(), cert(location="tls/b:443/cert/0")))
    section = text.split("## Signatures, certificates and identity")[1].split("\n## ")[0]
    assert "| 1 | 60.0 | `tls/a:443/cert/0` | RSA 2048 | 2036-01-01 |" in section
    assert "`tls/b:443/cert/0`" in section and "key-exchange" not in section
    assert "## Signatures, certificates and identity" not in report(scored(kex()))
```

(`cert()` in this file carries `not_after: 2036-01-01` and scores 60.0 with the policy defaults; if the first row's score differs, read it from `scored(...)` rather than changing the report.)

Append to `tests/test_code_collector.py`:

```python
def test_a_finding_in_a_configuration_file_is_a_configuration_change(tmp_path):
    repo = config_repo(tmp_path, {"nginx.conf": "ssl_ecdh_curve prime256v1;\n",
                                  "Dockerfile": "ENV GODEBUG=tlsmlkem=0\n"})
    for draft in code.scan_config_files(repo):
        assert draft["enrichment"] == {"changeability": "configuration",
                                       "sources": ["changeability: a configuration file"]}
```

- [ ] **Step 2: Run them and see them fail**

Run: `uv run pytest tests/test_report.py tests/test_code_collector.py -q -k "quick_wins or own_track or configuration_change"`
Expected: FAIL — `IndexError` from the missing sections; `KeyError: 'enrichment'`.

- [ ] **Step 3: The report sections**

In `pqc/report.py` `build_report`, insert immediately before the `if ranked:` block that writes "## Commitments":

```python
    quick = [f for f in ranked if f.crypto.quantum_risk == "hndl"
             and f.score_detail.effort == "low"
             and "changeability" not in f.score_detail.assumed]
    if quick:
        lines += ["", "## Quick wins", "",
                  "Classical key exchange that a configuration change can move to a hybrid "
                  "group. Start here:", ""]
        lines += [f"- `{_cell(f.asset.location)}`: {_cell(_crypto(f))}, score {f.score} "
                  f"(`{f.id}`)" for f in quick]

    slow = [f for f in ranked if f.crypto.quantum_risk == "signature"]
    if slow:
        lines += ["", "## Signatures, certificates and identity", "",
                  "This is a separate and slower track: it depends on certificate "
                  "authorities, identity providers and every party that verifies. Plan it "
                  "on its own timeline; the dates are when each certificate expires.", "",
                  "| # | Score | Asset | Cryptography | Expires | Finding |",
                  "| --- | --- | --- | --- | --- | --- |"]
        for position, f in enumerate(slow, 1):
            expires = f.certificate.not_after if f.certificate else "-"
            lines.append(f"| {position} | {f.score} | `{_cell(f.asset.location)}` | "
                         f"{_cell(_crypto(f))} | {_cell(expires)} | `{f.id}` |")
```

- [ ] **Step 4: Configuration findings**

In `pqc/collectors/code.py` `scan_config_files`, add to the draft dict after `"confidence": confidence,`:

```python
                "enrichment": {"changeability": "configuration",
                               "sources": ["changeability: a configuration file"]},
```

- [ ] **Step 5: Run the tests, then the suite**

Run: `uv run pytest tests/test_report.py tests/test_code_collector.py -q`
Expected: all pass.

Run: `uv run pytest -q`
Expected: all pass.

- [ ] **Step 6: Commit**

```bash
git add pqc tests
git commit -m "Report: quick wins and a separate signature track; configuration findings are configuration changes"
```

---

### Task 4: The lab, the blueprint and the README

**Files:**
- Create: `engagements/lab/commitments.yaml`
- Modify: `engagements/lab/engagement.yaml` (`assets`), `tests/test_lab_e2e.py`, `README.md`, `blueprint/playbook.md`, `blueprint/engagement-kit.md`, `blueprint/adoption-guide.md`
- Test: `tests/test_lab_e2e.py`, `tests/test_engagements.py`, `tests/test_blueprint.py`

**Interfaces:**
- Consumes: everything from Tasks 1–3.

- [ ] **Step 1: Declare the lab's assets**

In `engagements/lab/engagement.yaml`, after the `exposure` block:

```yaml
# What no collector can see: who owns an asset, what its data is, how long the
# data must stay secret, and how hard the asset is to change.
assets:
  "repo/payments":
    owner: "@team-payments"
    data_class: customer
    shelf_life_years: 7
    changeability: own
  "tls/localhost:8443":
    changeability: configuration
  "aws/123456789012/us-east-1/elb":
    changeability: configuration
```

Run: `uv run pqc validate engagements/lab/engagement.yaml`
Expected: three `declared for …` lines, `accepted.yaml: 1 finding accepted and held out of the backlog`, and `Nothing was contacted.`

- [ ] **Step 2: Commit two findings**

Write `engagements/lab/commitments.yaml`. The two ids are the lab's classical web endpoint and the legacy RSA key generation; check them against `engagements/lab/baseline/cbom.json` (search for `tls/localhost:8443/key-exchange` and `repo/legacy/main.go#rsa-keygen-1`) before writing:

```yaml
# Who will change what, by when. See blueprint/engagement-kit.md.
commitments:
  - finding: tls:a32dd273db81
    owner: platform team
    path: tls-key-exchange
    by: 2027-03-31
  # Dated in the past on purpose: the lab shows what an overdue commitment
  # looks like.
  - finding: code:4c80e00a1bda
    owner: legacy maintainers
    path: code-key-generation
    by: 2026-11-30
```

- [ ] **Step 3: Lab tests**

The lab must be running (`lab/up.sh`). In `tests/test_lab_e2e.py`:

In `test_the_seeded_high_risk_items_rank_at_the_top`, the payments key generation now scores 80 (its declared shelf life is seven years), so remove `"repo/payments/keys.py#rsa-keygen-1"` from the set of items at 100, change the comment to "Eight seeded items tie at the top score; the ninth is lower", and change the last line of that block to:

```python
    assert {f.crypto.quantum_risk for f in ranked[:8]} == {"hndl"} and ranked[8].score < 100.0
```

Append:

```python
def test_the_lab_report_shows_quick_wins_commitments_and_the_signature_track():
    from datetime import date

    from pqc.accept import load_accepted
    from pqc.commitments import load_commitments
    from pqc.report import build_report

    engagement = load_engagement(Path("engagements/lab/engagement.yaml"))
    policy = load_policy(engagement.policy_profile)
    result = run(engagement, policy)
    assert result.ok, result.surfaces
    beside = Path("engagements/lab")
    findings = assess(
        result.findings, engagement, policy,
        accepted=load_accepted(beside / "accepted.yaml"),
        commitments=load_commitments(beside / "commitments.yaml"),
        today=date(2026, 12, 6), examined={s.collector for s in result.surfaces},
    ).findings

    by_location = {f.asset.location: f for f in findings}
    payments = by_location["repo/payments/keys.py#rsa-keygen-1"]
    assert payments.enrichment.owner == "@team-payments" and payments.score == 80.0
    assert "shelf_life_years" not in payments.score_detail.assumed

    text = build_report(engagement, result.run_id, result.surfaces, findings, [])
    quick = text.split("## Quick wins")[1].split("\n## ")[0]
    assert {line.split("`")[1] for line in quick.splitlines() if line.startswith("- ")} == {
        "tls/localhost:8443/key-exchange",
        "aws/123456789012/us-east-1/elb/shop/listener/443/key-exchange",
        "repo/legacy/deploy/nginx.conf#tls-groups-1",
        "repo/legacy/deploy/sshd_config#ssh-kex-1",
        "repo/legacy/Dockerfile#go-pq-off-1",
    }
    commitments = text.split("## Commitments")[1].split("\n## ")[0]
    assert "2 of " in commitments and "1 is past its date." in commitments
    assert "| 2026-11-30 | legacy maintainers | `code-key-generation` | `repo/legacy/main.go#rsa-keygen-1` |" in commitments
    assert "## Signatures, certificates and identity" in text
```

Run: `uv run pytest -m lab -q`
Expected: all pass. The drift baseline is unaffected (ids do not change); if `test_the_lab_matches_its_committed_baseline` fails, something changed an id and must be found, not accepted.

- [ ] **Step 4: Run the lab**

```bash
uv run pqc run engagements/lab/engagement.yaml --no-model
uv run pqc eval engagements/lab/engagement.yaml
uv run pqc drift engagements/lab/engagement.yaml
```

Expected: `36 findings`; `overall recall 100%, precision 100%`; `PASS`. The run prints `note: 1 commitment is past its date: code:4c80e00a1bda`. Read `engagements/lab/out/report.md`: it has "Quick wins" with five items, "Signatures, certificates and identity", and "Commitments" with two rows, one marked overdue.

- [ ] **Step 5: Documentation**

`README.md`:
- Status line: "Steps 1 to 8", and add "declared asset facts, commitments" to the engine's list.
- In the section that describes the engagement file (or, if there is none, after "Accepting a finding"), add:

```markdown
## Declaring what the tool cannot see

No collector can see who owns an asset, what data it protects, how long that
data must stay secret, or how hard the asset is to change. State them in the
engagement file, by location prefix:

    assets:
      "repo/payments":
        owner: "@team-payments"
        data_class: customer
        shelf_life_years: 7
        changeability: own

A declaration fills a value only where it is unknown, and a longer prefix
overrides a shorter one. Without these the ranking uses the policy's defaults
and the report says which rankings rest on assumptions.

## Commitments

A backlog item is not owned until someone says who will change it, how, and by
when. Record that in `commitments.yaml` beside the engagement file:

    commitments:
      - finding: tls:0123456789ab
        owner: platform team
        path: tls-key-exchange
        by: 2027-03-31

`path` is one of the remediation patterns in `blueprint/remediation-patterns.md`.
The report lists every commitment by date, marks the overdue ones, and names
the highest ranked items that have none. It also separates quick wins
(classical key exchange a configuration change can fix) from the slower
signature and certificate track.
```

`blueprint/playbook.md`:
- Phase 3 ("Enrich and rank"), in **Do**: add "State the owner, data class, shelf life and changeability of each asset in the engagement file's `assets` section; a declared value replaces a policy default."
- Phase 4 ("Plan"), in **Do**: add "Record each item's owner, remediation pattern and date in `commitments.yaml`. Take the report's quick wins first, and plan the signature and certificate track on its own timeline." Change **Exit** to "A phased plan that each owner has agreed, a commitment for every item in it, and a committed baseline."
- Phase 5 ("Migrate"), in **Do**: add the paragraph

```markdown
A change of cryptography is finished when the system still does its job. For
each change, check four things before it is called done: the business function
works end to end; tenants and environments are still isolated from each other;
availability and latency are within their targets (hybrid key exchange makes
handshakes larger); and backup, restore and rollback still work with the new
keys and certificates.
```

`blueprint/engagement-kit.md`: add two sections before "Skills":

```markdown
## Commitments

Every backlog item the client intends to fix gets three things: an owner, a
remediation pattern and a date. Record them in `commitments.yaml` beside the
engagement file; the report then shows who has committed, what is overdue and
which highly ranked items nobody owns. Review the list at every readout. An
item nobody will own is either accepted with a reason or escalated to the
sponsor.

## Supplier register

Some cryptography only a supplier can change. Ask every such supplier in
writing, today, and keep the answers in one table:

| Supplier | Product or service | What it controls | Asked on | Answer | Date promised | Next follow-up |
| --- | --- | --- | --- | --- | --- | --- |
| (name) | (what you buy) | (which findings) | (date) | (what they said) | (their date) | (date) |

Cover network and internet providers, certificate authorities, identity
providers, cloud providers and security vendors. The questions to ask are in
the vendor-neutrality guide. A supplier with no date is a risk for the
leadership brief.
```

`blueprint/adoption-guide.md`, under "Known limits": add "- **Commitments are reported, not enforced.** An overdue commitment appears in the report and the run's notes; it does not fail a run or the drift check."

Run: `uv run pytest tests/test_blueprint.py tests/test_engagements.py -q`
Expected: PASS. `tests/test_blueprint.py` checks backticked names against what exists; if it rejects one, the name is wrong or should not be in backticks.

- [ ] **Step 6: Run everything and commit**

Run: `uv run pytest -q` and `uv run pytest -m lab -q`
Expected: all pass.

```bash
git add engagements/lab tests README.md blueprint
git commit -m "Lab declares its assets and two commitments; blueprint covers commitments, verification and a supplier register"
```

---

## After the last task

- The kickoff skill (`pqc-engagement`) does not know the `assets` key. It says the file has "these keys and no others", which stays true of what it writes but means it never records an owner or a shelf life the notes state. Teaching it needs an eval first and the skill is at its word limit; report this as the next follow-up.
- The video does not show step 8. Tell the user; do not re-render unasked.
- Ask the user before merging or pushing.
