from pqc.agents import AgentError
from pqc.assess import assess
from pqc.engagement import Engagement
from pqc.finding import Finding
from pqc.policy import load_policy
from tests.helpers import finding_dict


def engagement(tmp_path):
    (tmp_path / "payments").mkdir(exist_ok=True)
    (tmp_path / "payments" / "CODEOWNERS").write_text("* @team-payments\n")
    return Engagement.model_validate(
        {
            "name": "lab",
            "tier": "small",
            "policy_profile": "nist",
            "model_mode": "on",
            "scope": {"repos": [str(tmp_path / "payments")]},
            "collectors": ["code"],
        }
    )


def wrapped():
    return Finding.model_validate(
        finding_dict(
            collector="code",
            location="repo/payments/vault.py#dynamic-crypto-import-1",
            function="unknown",
            algorithm="unknown",
            key_size=None,
            quantum_risk="unknown",
            policy_rule="nist/unmatched",
            asset_type="source_code",
            confidence="low",
            evidence="repo/payments/vault.py:6: Crypto library loaded dynamically",
        )
    )


class Skills:
    """Answers each skill; records the order they were called in."""

    def __init__(self, fail=()):
        self.order, self.fail = [], set(fail)

    def __call__(self, call):
        self.order.append(call.skill)
        if call.skill in self.fail:
            raise AgentError(f"{call.skill} ({call.label}): the model budget for this run is spent")
        if call.skill == "pqc-triage":
            hit = call.prompt.split("- id: ")[1].split("\n")[0]
            return {
                "results": [
                    {
                        "id": hit,
                        "verdict": "true_positive",
                        "algorithm": "ECDSA",
                        "function": "key_generation",
                        "key_size": 256,
                    }
                ]
            }
        if call.skill == "pqc-enrich":
            unknown = {"value": "unknown", "source": ""}
            return {
                "owner": {"value": "team-payments", "source": "CODEOWNERS"},
                "data_class": unknown,
                "shelf_life_years": unknown,
                "changeability": unknown,
            }
        first = call.prompt.split('"id": "')[1].split('"')[0]
        return {"summary": [f"Start with [{first}]."], "items": []}


def test_without_a_runner_only_scoring_runs(tmp_path):
    policy = load_policy("nist")
    result = assess([wrapped()], engagement(tmp_path), policy)
    (finding,) = result.findings
    assert finding.score == 30.0 and finding.triage is None
    assert result.narrative is None
    assert result.notes == [
        "model mode is off: triage and enrichment were skipped and the report has no narrative"
    ]


def test_stages_run_in_order_and_each_builds_on_the_last(tmp_path):
    skills = Skills()
    result = assess([wrapped()], engagement(tmp_path), load_policy("nist"), skills)
    assert skills.order == ["pqc-triage", "pqc-enrich", "pqc-report"]
    (finding,) = result.findings
    assert finding.crypto.quantum_risk == "hndl"  # triage, then policy
    assert finding.enrichment.owner == "team-payments"  # enrich
    assert finding.score == 100.0  # scored after both
    assert result.narrative.summary == [f"Start with [{finding.id}]."]
    assert result.notes == []


def test_a_failing_stage_is_a_note_and_the_rest_still_run(tmp_path):
    skills = Skills(fail={"pqc-triage", "pqc-report"})
    result = assess([wrapped()], engagement(tmp_path), load_policy("nist"), skills)
    (finding,) = result.findings
    assert finding.crypto.quantum_risk == "unknown" and finding.score == 30.0
    assert finding.enrichment.owner == "team-payments"
    assert result.narrative is None
    assert len(result.notes) == 2
    assert result.notes[0].startswith("triage was skipped")
    assert result.notes[1].startswith("the report has no narrative")


def test_findings_come_back_sorted_by_id(tmp_path):
    extra = Finding.model_validate(finding_dict())
    result = assess([wrapped(), extra], engagement(tmp_path), load_policy("nist"), Skills())
    assert [f.id for f in result.findings] == sorted(f.id for f in result.findings)


def test_accepted_findings_are_marked_before_the_backlog_is_built(tmp_path):
    from datetime import date

    from pqc.accept import Acceptance
    from pqc.report import backlog

    finding = wrapped()
    entry = Acceptance(finding=finding.id, reason="A test double, not shipped.", by="qa")
    result = assess(
        [finding],
        engagement(tmp_path),
        load_policy("nist"),
        accepted=[entry],
        today=date(2026, 12, 6),
        examined={"code"},
    )
    assert result.findings[0].accepted.by == "qa"
    assert backlog(result.findings) == []
