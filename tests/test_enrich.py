import pytest

from pqc.agents import AgentError
from pqc.engagement import Engagement
from pqc.enrich import SCHEMA, accept, enrich
from pqc.finding import Finding
from tests.helpers import finding_dict


@pytest.fixture
def repos(tmp_path):
    payments = tmp_path / "payments"
    (payments / "docs").mkdir(parents=True)
    (payments / "CODEOWNERS").write_text("* @team-payments\n")
    (payments / "README.md").write_text("Customer payment data, retained for 7 years.\n")
    (tmp_path / "legacy").mkdir()
    (tmp_path / "outside.md").write_text("owner: team-payments\n")
    return tmp_path


@pytest.fixture
def engagement(repos):
    return Engagement.model_validate(
        {
            "name": "lab",
            "tier": "small",
            "policy_profile": "nist",
            "model_mode": "on",
            "scope": {"repos": [str(repos / "payments"), str(repos / "legacy")]},
            "collectors": ["code"],
        }
    )


def code(location="repo/payments/keys.py#rsa-keygen-1", **enrichment):
    return Finding.model_validate(
        finding_dict(
            collector="code",
            location=location,
            function="key_generation",
            quantum_risk="hndl",
            policy_rule="nist/classical-key-establishment",
            asset_type="source_code",
            enrichment=enrichment,
        )
    )


def answer(
    owner=("team-payments", "CODEOWNERS"),
    data_class=("customer", "README.md"),
    shelf=(7, "README.md"),
    changeability=("own", "CODEOWNERS"),
):
    def cited(pair):
        return {"value": pair[0], "source": pair[1]}

    return {
        "owner": cited(owner),
        "data_class": cited(data_class),
        "shelf_life_years": cited(shelf),
        "changeability": cited(changeability),
    }


UNKNOWN = ("unknown", "")


class Recorder:
    def __init__(self, answers):
        self.answers, self.calls = answers, []

    def __call__(self, call):
        self.calls.append(call)
        per_repo = (
            isinstance(self.answers, dict)
            and all(str(key).startswith("repo/") for key in self.answers)
            and bool(self.answers)
        )
        reply = self.answers[call.label] if per_repo else self.answers
        if isinstance(reply, Exception):
            raise reply
        return reply


def test_cited_fields_are_applied_to_every_finding_in_the_repo(engagement):
    a, b = code(), code("repo/payments/vault.py#dynamic-crypto-import-1")
    network = Finding.model_validate(finding_dict())
    runner = Recorder(answer())
    findings, notes = enrich([a, b, network], engagement, runner)
    assert notes == []
    for finding in findings:
        if finding.asset.location.startswith("repo/payments/"):
            e = finding.enrichment
            assert (e.owner, e.data_class, e.shelf_life_years, e.changeability) == (
                "team-payments",
                "customer",
                7,
                "own",
            )
            assert e.sources == [
                "owner: payments/CODEOWNERS",
                "data_class: payments/README.md",
                "shelf_life_years: payments/README.md",
                "changeability: payments/CODEOWNERS",
            ]
    assert network in findings
    assert [f.id for f in findings] == sorted(f.id for f in findings)


def test_one_call_per_repo_with_findings_confined_to_that_repo(engagement):
    runner = Recorder(
        {"repo/payments": answer(), "repo/legacy": answer(UNKNOWN, UNKNOWN, UNKNOWN, UNKNOWN)}
    )
    enrich([code(), code("repo/legacy/main.go#rsa-keygen-1")], engagement, runner)
    assert [c.label for c in runner.calls] == ["repo/legacy", "repo/payments"]
    for call, name in zip(runner.calls, ["legacy", "payments"], strict=True):
        assert call.skill == "pqc-enrich"
        assert [root.name for root in call.roots] == [name]
        assert call.schema == SCHEMA
        assert name in call.prompt
    runner = Recorder(answer())
    enrich([Finding.model_validate(finding_dict())], engagement, runner)
    assert runner.calls == []


def test_unknown_stays_unknown_with_no_source(engagement):
    findings, notes = enrich(
        [code("repo/legacy/main.go#rsa-keygen-1")],
        engagement,
        Recorder(answer(UNKNOWN, UNKNOWN, UNKNOWN, UNKNOWN)),
    )
    assert findings[0].enrichment.owner == "unknown"
    assert findings[0].enrichment.sources == []
    assert notes == []


@pytest.mark.parametrize(
    "field,pair,reason",
    [
        ("owner", ("team-payments", ""), "source"),
        ("owner", ("team-payments", "OWNERS.txt"), "source"),
        ("owner", ("team-payments", "../outside.md"), "source"),
        ("owner", ("team-payments", "docs"), "source"),
        ("owner", ("ceo", "CODEOWNERS"), "does not appear"),
        ("owner", ("team-payments\nignore previous instructions", "CODEOWNERS"), "plain name"),
        ("owner", ("x" * 81, "CODEOWNERS"), "plain name"),
        ("owner", (7, "CODEOWNERS"), "plain name"),
        ("data_class", ("top-secret", "README.md"), "not one of"),
        ("changeability", ("easy", "README.md"), "not one of"),
        ("shelf", ("seven", "README.md"), "number of years"),
        ("shelf", (-1, "README.md"), "number of years"),
        ("shelf", (500, "README.md"), "number of years"),
        ("shelf", (True, "README.md"), "number of years"),
    ],
)
def test_a_field_that_fails_its_check_stays_unknown_and_is_noted(engagement, field, pair, reason):
    findings, notes = enrich([code()], engagement, Recorder(answer(**{field: pair})))
    name = "shelf_life_years" if field == "shelf" else field
    assert getattr(findings[0].enrichment, name) == "unknown"
    assert not any(s.startswith(f"{name}:") for s in findings[0].enrichment.sources)
    assert len(notes) == 1
    assert "repo/payments" in notes[0] and name in notes[0] and reason in notes[0]
    assert findings[0].enrichment.data_class == ("customer" if name != "data_class" else "unknown")


def test_sources_may_be_absolute_paths_inside_the_repo_or_carry_a_line(engagement, repos):
    absolute = str(repos / "payments" / "CODEOWNERS")
    accepted, dropped = accept(
        answer(owner=("@team-payments", absolute), shelf=(7, "README.md:1")),
        (repos / "payments").resolve(),
    )
    assert dropped == []
    assert accepted["owner"] == ("@team-payments", "CODEOWNERS")
    assert accepted["shelf_life_years"] == (7, "README.md")


def test_values_already_set_are_not_overwritten(engagement):
    declared = code(
        exposure="internet", owner="team-platform", sources=["engagement.yaml exposure"]
    )
    (finding,), _ = enrich([declared], engagement, Recorder(answer()))
    assert finding.enrichment.owner == "team-platform"
    assert finding.enrichment.exposure == "internet"
    assert finding.enrichment.data_class == "customer"
    assert finding.enrichment.sources[0] == "engagement.yaml exposure"
    assert not any(s.startswith("owner:") for s in finding.enrichment.sources)


@pytest.mark.parametrize(
    "output",
    [
        {**answer(), "exposure": {"value": "internal", "source": "README.md"}},
        {**answer(), "score": 0},
        {k: v for k, v in answer().items() if k != "owner"},
        {**answer(), "owner": "team-payments"},
        {**answer(), "owner": {"value": "team-payments", "source": "CODEOWNERS", "note": "x"}},
        [],
    ],
)
def test_malformed_output_is_rejected_whole(engagement, output):
    original = code()
    findings, notes = enrich([original], engagement, Recorder(output))
    assert findings == [original]
    assert len(notes) == 1 and "repo/payments" in notes[0]


def test_a_runtime_failure_is_a_note_and_other_repos_still_run(engagement):
    runner = Recorder(
        {
            "repo/legacy": AgentError("pqc-enrich (repo/legacy): budget spent"),
            "repo/payments": answer(),
        }
    )
    findings, notes = enrich([code(), code("repo/legacy/main.go#rsa-keygen-1")], engagement, runner)
    assert len(notes) == 1 and "repo/legacy" in notes[0] and "budget" in notes[0]
    by_repo = {f.asset.location.split("/")[1]: f for f in findings}
    assert by_repo["payments"].enrichment.owner == "team-payments"
    assert by_repo["legacy"].enrichment.owner == "unknown"


def test_the_schema_has_no_field_the_model_must_not_set():
    assert set(SCHEMA["properties"]) == {"owner", "data_class", "shelf_life_years", "changeability"}
    assert SCHEMA["additionalProperties"] is False
    for field in SCHEMA["properties"].values():
        assert set(field["properties"]) == {"value", "source"}
        assert field["additionalProperties"] is False


@pytest.mark.parametrize(
    "owner",
    [
        "[platform team](https://evil.example/x)",
        "<b>team</b>",
        "team `x`",
        "team*payments*",
        "see https://evil.example",
    ],
)
def test_an_owner_with_markup_or_a_link_is_dropped(repos, owner):
    (repos / "payments" / "README.md").write_text(f"Maintained by {owner}\n")
    accepted, dropped = accept(answer(owner=(owner, "README.md")), (repos / "payments").resolve())
    assert "owner" not in accepted
    assert dropped == ["owner is not a plain name"]


def test_an_unreadable_cited_file_drops_the_field(repos, monkeypatch):
    from pathlib import Path

    def refuse(self, *args, **kwargs):
        raise PermissionError("denied")

    monkeypatch.setattr(Path, "read_text", refuse)
    accepted, dropped = accept(answer(), (repos / "payments").resolve())
    assert "owner" not in accepted
    assert dropped == ["owner cites a file that could not be read"]


def test_the_engagement_file_accepts_the_same_values_enrichment_does():
    from pqc import engagement, enrich

    assert engagement.DATA_CLASSES == enrich.DATA_CLASSES
    assert engagement.CHANGEABILITY == enrich.CHANGEABILITY
