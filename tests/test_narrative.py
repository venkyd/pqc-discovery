import json

import pytest

from pqc.agents import AgentError
from pqc.engagement import Engagement
from pqc.finding import Finding
from pqc.narrative import SCHEMA, NarrativeError, narrate, validate_narrative
from pqc.policy import load_policy
from pqc.report import backlog
from pqc.scoring import score_findings
from tests.helpers import finding_dict

ENGAGEMENT = Engagement.model_validate(
    {
        "name": "lab",
        "tier": "small",
        "policy_profile": "nist",
        "model_mode": "on",
        "scope": {"tls": ["a:443"]},
        "collectors": ["tls"],
    }
)
A, B = "tls:0123456789ab", "code:ba9876543210"
ALLOWED = {A, B}


def good():
    return {
        "summary": [
            f"The exposed endpoint is the first thing to fix [{A}].",
            f"Two items share one cause [{A}] [{B}].",
        ],
        "items": [
            {"id": A, "text": "Recorded traffic can be decrypted later."},
            {"id": B, "text": f"Generated keys outlive the code, like [{A}]."},
        ],
    }


def test_a_well_formed_narrative_is_accepted():
    narrative = validate_narrative(good(), ALLOWED)
    assert len(narrative.summary) == 2
    assert narrative.items[A] == "Recorded traffic can be decrypted later."


def change(path, value):
    output = good()
    target = output
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    return output


@pytest.mark.parametrize(
    "output,message",
    [
        (
            change(["summary", 0], "The exposed endpoint is the first thing to fix."),
            "cites no finding",
        ),
        (change(["summary", 0], "See [tls:ffffffffffff] first."), "not in this run"),
        (change(["summary", 1], f"Fine [{A}] but also [k8s:000000000000]."), "not in this run"),
        (change(["summary", 0], f"Read https://example.com [{A}]."), "link or markup"),
        (change(["summary", 0], f"Read [this](x) [{A}]."), "link or markup"),
        (change(["summary", 0], f"<b>Urgent</b> [{A}]."), "link or markup"),
        (change(["summary", 0], f"Run `rm -rf` [{A}]."), "link or markup"),
        (change(["summary", 0], f"a | b [{A}]"), "link or markup"),
        (change(["summary", 0], f"# Heading [{A}]"), "link or markup"),
        (change(["summary", 0], f"- bullet [{A}]"), "link or markup"),
        (change(["summary", 0], f"Line one [{A}].\nLine two."), "one line"),
        (change(["summary", 0], "x" * 690 + f" [{A}]."), "too long"),
        (change(["summary", 0], "   "), "empty"),
        (change(["summary", 0], 7), "empty"),
        (change(["summary"], []), "paragraphs"),
        (change(["summary"], [f"p [{A}]."] * 5), "paragraphs"),
        (change(["summary"], f"p [{A}]."), "shape"),
        (change(["items", 0, "id"], "tls:ffffffffffff"), "not in this run"),
        (change(["items", 1, "id"], A), "twice"),
        (change(["items", 0, "id"], [A]), "not in this run"),
        (change(["items", 0, "text"], "See [k8s:000000000000]."), "not in this run"),
        (change(["items", 0, "text"], "x" * 401), "too long"),
        (change(["items", 0], {"id": A, "text": "ok", "score": 100}), "shape"),
        (change(["items"], {"id": A}), "shape"),
        ({**good(), "ranking": [B, A]}, "shape"),
        ({"summary": good()["summary"]}, "shape"),
        ("just text", "shape"),
    ],
)
def test_anything_else_is_rejected(output, message):
    with pytest.raises(NarrativeError, match=message):
        validate_narrative(output, ALLOWED)


def test_items_are_optional():
    assert validate_narrative({**good(), "items": []}, ALLOWED).items == {}


def top_findings():
    kex = finding_dict(
        location="tls/a:443/key-exchange",
        function="key_exchange",
        algorithm="X25519",
        key_size=None,
        quantum_risk="hndl",
        policy_rule="nist/classical-key-establishment",
        asset_type="tls_endpoint",
        enrichment={"exposure": "internet", "owner": "team-shop"},
    )
    cert = finding_dict(
        certificate={
            "not_before": "2026-01-01",
            "not_after": "2036-01-01",
            "issuer": "CN=x",
            "subject": "CN=x",
        }
    )
    scored = score_findings(
        [Finding.model_validate(kex), Finding.model_validate(cert)], load_policy("nist")
    )
    return backlog(scored)


class Recorder:
    def __init__(self, answer):
        self.answer, self.calls = answer, []

    def __call__(self, call):
        self.calls.append(call)
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer(call) if callable(self.answer) else self.answer


def test_narrate_sends_ranked_metadata_and_no_file_access():
    top = top_findings()
    runner = Recorder(lambda call: {"summary": [f"Start here [{top[0].id}]."], "items": []})
    narrative, notes = narrate(top, ENGAGEMENT, runner)
    assert notes == []
    assert narrative.summary == [f"Start here [{top[0].id}]."]
    (call,) = runner.calls
    assert call.skill == "pqc-report" and call.roots == () and call.schema == SCHEMA
    sent = json.loads(call.prompt[call.prompt.index("[") :])
    assert [item["id"] for item in sent] == [f.id for f in top]
    assert sent[0]["rank"] == 1 and sent[0]["score"] == 100.0
    assert sent[0]["owner"] == "team-shop" and sent[0]["exposure"] == "internet"
    assert sent[1]["certificate_not_after"] == "2036-01-01"
    assert "evidence" not in sent[0]


@pytest.mark.parametrize(
    "answer,message",
    [
        ({"summary": ["No citation here."], "items": []}, "cites no finding"),
        ({"summary": ["See [tls:ffffffffffff]."], "items": []}, "not in this run"),
        (AgentError("pqc-report (report): the model budget for this run is spent"), "budget"),
    ],
)
def test_a_failed_narrative_means_no_narrative_and_a_note(answer, message):
    narrative, notes = narrate(top_findings(), ENGAGEMENT, Recorder(answer))
    assert narrative is None
    assert len(notes) == 1
    assert notes[0].startswith("the report has no narrative:") and message in notes[0]


def test_nothing_to_narrate_makes_no_call():
    runner = Recorder({"summary": [], "items": []})
    assert narrate([], ENGAGEMENT, runner) == (None, [])
    assert runner.calls == []


def test_a_rejection_does_not_repeat_what_the_model_wrote():
    output = good()
    output["items"][0]["id"] = "[a](https://evil.example/x)"
    with pytest.raises(NarrativeError) as caught:
        validate_narrative(output, ALLOWED)
    assert "not in this run" in str(caught.value)
    assert "evil" not in str(caught.value) and "](" not in str(caught.value)
