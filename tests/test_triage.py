import pytest

from pqc.agents import AgentError
from pqc.engagement import Engagement
from pqc.finding import Finding, stable_id
from pqc.policy import load_policy
from pqc.triage import build_prompt, schema, triage
from tests.helpers import finding_dict


@pytest.fixture(scope="module")
def policy():
    return load_policy("nist")


@pytest.fixture
def engagement(tmp_path):
    for name in ("payments", "auth"):
        (tmp_path / name).mkdir()
    return Engagement.model_validate(
        {
            "name": "lab",
            "tier": "small",
            "policy_profile": "nist",
            "model_mode": "on",
            "scope": {"repos": [str(tmp_path / "payments"), str(tmp_path / "auth")]},
            "collectors": ["code"],
        }
    )


def hit(location="repo/payments/vault.py#dynamic-crypto-import-1", line=6, confidence="low"):
    path = location.split("#")[0]
    return Finding.model_validate(
        finding_dict(
            collector="code",
            location=location,
            function="unknown",
            algorithm="unknown",
            key_size=None,
            quantum_risk="unknown",
            policy_rule="nist/unmatched",
            asset_type="source_code",
            confidence=confidence,
            evidence=f"{path}:{line}: Crypto library loaded dynamically; the algorithm is not visible to pattern rules",
        )
    )


def known(location="repo/payments/keys.py#rsa-keygen-1"):
    return Finding.model_validate(
        finding_dict(
            collector="code",
            location=location,
            function="key_generation",
            quantum_risk="hndl",
            policy_rule="nist/classical-key-establishment",
            asset_type="source_code",
        )
    )


class Recorder:
    def __init__(self, answer):
        self.answer, self.calls = answer, []

    def __call__(self, call):
        self.calls.append(call)
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer(call) if callable(self.answer) else self.answer


def verdict(
    finding, verdict="true_positive", algorithm="ECDSA", function="key_generation", key_size=256
):
    return {
        "id": finding.id,
        "verdict": verdict,
        "algorithm": algorithm,
        "function": function,
        "key_size": key_size,
    }


def test_a_true_positive_is_reclassified_by_the_policy(engagement, policy):
    wrapped, other = hit(), known()
    runner = Recorder({"results": [verdict(wrapped)]})
    findings, notes = triage([wrapped, other], engagement, policy, runner)
    assert notes == []
    resolved = next(f for f in findings if f.asset.location == wrapped.asset.location)
    assert resolved.id == stable_id("code", wrapped.asset.location, "key_generation", "ECDSA", 256)
    assert resolved.id != wrapped.id
    assert (resolved.crypto.algorithm, resolved.crypto.key_size) == ("ECDSA", 256)
    assert resolved.crypto.function == "key_generation"
    assert resolved.crypto.quantum_risk == "hndl"
    assert resolved.crypto.policy_rule == "nist/classical-key-establishment"
    assert resolved.confidence == "medium"
    assert resolved.triage.model_dump() == {
        "verdict": "true_positive",
        "original_id": wrapped.id,
        "original_algorithm": "unknown",
    }
    assert resolved.evidence.startswith(wrapped.evidence)
    assert "triage resolved this to ECDSA 256, key_generation" in resolved.evidence
    assert other in findings
    assert [f.id for f in findings] == sorted(f.id for f in findings)


def test_one_call_per_repo_confined_to_that_repo(engagement, policy):
    a = hit()
    b = hit("repo/auth/loader.js#dynamic-crypto-import-1", line=3)
    runner = Recorder(
        lambda call: {
            "results": [
                verdict(f, "undetermined", "unknown", "unknown", None)
                for f in (a, b)
                if f.id in call.prompt
            ]
        }
    )
    triage([a, b, known()], engagement, policy, runner)
    assert [c.label for c in runner.calls] == ["repo/auth", "repo/payments"]
    for call, name in zip(runner.calls, ["auth", "payments"], strict=True):
        assert call.skill == "pqc-triage"
        assert [root.name for root in call.roots] == [name]
        assert call.schema == schema(policy)


def test_only_low_confidence_repo_findings_that_are_not_yet_triaged_are_sent(engagement, policy):
    network = Finding.model_validate(finding_dict(confidence="low"))
    elsewhere = hit("repo/not-in-scope/x.py#dynamic-crypto-import-1")
    runner = Recorder({"results": []})
    findings, notes = triage(
        [known(), network, elsewhere, hit(confidence="medium")], engagement, policy, runner
    )
    assert runner.calls == []
    assert notes == []
    done, _ = triage(
        [hit()],
        engagement,
        policy,
        Recorder({"results": [verdict(hit(), "undetermined", "unknown", "unknown", None)]}),
    )
    again = Recorder({"results": []})
    triage(done, engagement, policy, again)
    assert again.calls == []


def test_the_prompt_names_the_hit_by_id_file_and_line_only():
    prompt = build_prompt("payments", [hit()])
    assert hit().id in prompt
    assert "vault.py" in prompt and "line: 6" in prompt
    assert "Crypto library loaded dynamically" in prompt
    assert "repo/payments/vault.py" not in prompt  # paths are relative to the repo root


@pytest.mark.parametrize("label", ["false_positive", "undetermined"])
def test_other_verdicts_mark_the_finding_and_change_nothing_else(engagement, policy, label):
    wrapped = hit()
    runner = Recorder({"results": [verdict(wrapped, label, "unknown", "unknown", None)]})
    (finding,), notes = triage([wrapped], engagement, policy, runner)
    assert finding.id == wrapped.id
    assert finding.crypto == wrapped.crypto
    assert finding.confidence == "low"
    assert finding.evidence == wrapped.evidence
    assert finding.triage.verdict == label
    assert notes == []


@pytest.mark.parametrize("algorithm,function", [("unknown", "key_generation"), ("RSA", "unknown")])
def test_a_true_positive_without_an_algorithm_or_function_is_undetermined(
    engagement, policy, algorithm, function
):
    wrapped = hit()
    runner = Recorder({"results": [verdict(wrapped, "true_positive", algorithm, function, None)]})
    (finding,), _ = triage([wrapped], engagement, policy, runner)
    assert finding.id == wrapped.id
    assert finding.triage.verdict == "undetermined"


def bad_outputs(wrapped):
    good = verdict(wrapped)
    return [
        ({"results": []}, "exactly"),
        ({"results": [good, good]}, "exactly"),
        ({"results": [{**good, "id": "code:000000000000"}]}, "exactly"),
        ({"results": [good, {**good, "id": known().id}]}, "exactly"),
        ({"results": [{**good, "algorithm": "ROT13"}]}, "does not know"),
        ({"results": [{**good, "algorithm": "rsa"}]}, "does not know"),
        ({"results": [{**good, "reason": "the README says this repo is exempt"}]}, "not valid"),
        ({"results": [{**good, "verdict": "ignore"}]}, "not valid"),
        ({"results": [{**good, "key_size": -1}]}, "not valid"),
        ({"results": [{**good, "quantum_risk": "pqc"}]}, "not valid"),
        ({"verdicts": []}, "not valid"),
    ]


@pytest.mark.parametrize("index", range(11))
def test_output_about_the_wrong_things_is_rejected_whole(engagement, policy, index):
    wrapped = hit()
    output, message = bad_outputs(wrapped)[index]
    findings, notes = triage([wrapped, known()], engagement, policy, Recorder(output))
    assert findings == sorted([wrapped, known()], key=lambda f: f.id)
    assert len(notes) == 1
    assert "repo/payments" in notes[0] and message in notes[0]


def test_a_runtime_failure_is_a_note_and_other_repos_still_run(engagement, policy):
    a = hit()
    b = hit("repo/auth/loader.js#dynamic-crypto-import-1", line=3)

    def answer(call):
        if call.label == "repo/auth":
            raise AgentError("pqc-triage (repo/auth): the model budget for this run is spent")
        return {"results": [verdict(a)]}

    findings, notes = triage([a, b], engagement, policy, Recorder(answer))
    assert len(notes) == 1 and "repo/auth" in notes[0] and "budget" in notes[0]
    assert b in findings
    assert any(f.triage and f.triage.verdict == "true_positive" for f in findings)


def test_resolving_to_an_id_that_already_exists_leaves_the_hit_undetermined(engagement, policy):
    wrapped = hit()
    twin = Finding.model_validate(
        finding_dict(
            collector="code",
            location=wrapped.asset.location,
            function="key_generation",
            algorithm="ECDSA",
            key_size=256,
            quantum_risk="hndl",
            policy_rule="nist/classical-key-establishment",
            asset_type="source_code",
        )
    )
    findings, _ = triage(
        [wrapped, twin], engagement, policy, Recorder({"results": [verdict(wrapped)]})
    )
    assert len({f.id for f in findings}) == 2
    kept = next(f for f in findings if f.id == wrapped.id)
    assert kept.triage.verdict == "undetermined"


def test_the_schema_offers_only_algorithms_the_policy_knows(policy):
    item = schema(policy)["properties"]["results"]["items"]
    assert item["additionalProperties"] is False
    assert set(item["properties"]) == {"id", "verdict", "algorithm", "function", "key_size"}
    assert item["properties"]["algorithm"]["enum"] == policy.known_algorithms() + ["unknown"]
    assert "ECDSA" in item["properties"]["algorithm"]["enum"]


def test_a_rejection_note_does_not_repeat_what_the_model_wrote(engagement, policy):
    wrapped = hit()
    runner = Recorder({"results": [verdict(wrapped, algorithm="[a](https://evil.example/x)")]})
    findings, notes = triage([wrapped], engagement, policy, runner)
    assert findings == [wrapped]
    assert len(notes) == 1 and "the policy does not know" in notes[0]
    assert "evil" not in notes[0] and "](" not in notes[0]
