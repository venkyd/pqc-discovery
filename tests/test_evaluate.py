from pathlib import Path

import pytest

from pqc.evaluate import evaluate, load_ground_truth
from pqc.finding import Finding
from tests.helpers import finding_dict

ITEMS = [
    {
        "id": "gt-cert",
        "collector": "tls",
        "location": "tls/a/cert/0",
        "algorithm": "RSA",
        "key_size": 2048,
        "quantum_risk": "signature",
    },
    {
        "id": "gt-kex",
        "collector": "tls",
        "location": "tls/a/key-exchange",
        "algorithm": "x25519mlkem768",
        "quantum_risk": "hybrid",
    },
    {
        "id": "gt-wrapped",
        "collector": "code",
        "location": "repo/vault.py#dynamic-crypto-import-1",
        "requires_triage": True,
    },
]


def cert(**over):
    return finding_dict(location="tls/a/cert/0", **over)


def kex(**over):
    base = dict(
        location="tls/a/key-exchange",
        function="key_exchange",
        algorithm="X25519MLKEM768",
        key_size=None,
        quantum_risk="hybrid",
        policy_rule="nist/hybrid-key-establishment",
        asset_type="tls_endpoint",
    )
    base.update(over)
    return finding_dict(**base)


def wrapped(**over):
    base = dict(
        collector="code",
        location="repo/vault.py#dynamic-crypto-import-1",
        function="unknown",
        algorithm="unknown",
        key_size=None,
        quantum_risk="unknown",
        policy_rule="nist/unmatched",
        asset_type="source_code",
        confidence="low",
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
    assert len(items) == 36
    assert len({i["id"] for i in items}) == 36
    assert len({(i["collector"], i["location"]) for i in items}) == 36
    assert {i["collector"] for i in items} == {"code", "tls", "ldap", "k8s", "aws"}
    assert sum(1 for i in items if i.get("requires_triage")) == 1
    for item in items:
        assert item.get("requires_triage") or "algorithm" in item


def triage_item():
    return {
        "id": "gt-wrapped",
        "collector": "code",
        "location": "repo/payments/vault.py#dynamic-crypto-import-1",
        "requires_triage": True,
        "algorithm_after_triage": "ECDSA",
        "key_size_after_triage": 256,
    }


def triaged(algorithm="ECDSA", key_size=256, verdict="true_positive"):
    return Finding.model_validate(
        finding_dict(
            collector="code",
            location="repo/payments/vault.py#dynamic-crypto-import-1",
            function="key_generation",
            algorithm=algorithm,
            key_size=key_size,
            quantum_risk="hndl",
            policy_rule="nist/classical-key-establishment",
            asset_type="source_code",
            confidence="medium",
            triage={
                "verdict": verdict,
                "original_id": "code:ccb2afbf039b",
                "original_algorithm": "unknown",
            },
        )
    )


def test_a_correctly_triaged_finding_still_matches_its_ground_truth_item():
    result = evaluate([triaged()], [triage_item()])
    assert result.missed == [] and result.unexpected == []


@pytest.mark.parametrize(
    "finding", [triaged(algorithm="RSA", key_size=2048), triaged(key_size=384)]
)
def test_a_wrongly_triaged_finding_does_not_match(finding):
    result = evaluate([finding], [triage_item()])
    assert result.missed == ["gt-wrapped"]
