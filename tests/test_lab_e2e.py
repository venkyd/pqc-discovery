"""End to end against the running lab. Run with: uv run pytest -m lab"""

from pathlib import Path

import pytest

import pqc.collectors  # noqa: F401
from pqc import graph
from pqc.assess import assess
from pqc.engagement import load_engagement
from pqc.engine import run
from pqc.evaluate import evaluate, load_ground_truth
from pqc.policy import load_policy
from pqc.report import backlog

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
    assert locations(lab_graph, "internet-classical-kex") == [
        "aws/123456789012/us-east-1/elb/shop/listener/443/key-exchange",
        "tls/localhost:8443/key-exchange",
    ]


def test_long_lived_classical_certificates_span_every_environment(lab_graph):
    assert set(locations(lab_graph, "long-lived-classical-certs")) == {
        "tls/localhost:8443/cert/0",
        "ldap/localhost:1636/cert/0",
        "ldap/localhost:1389/cert/0",
        "k8s/pqc-lab/ns/shop/secret/shop-tls/cert/0",
        "k8s/pqc-lab/ns/cert-manager/secret/lab-ca-keypair/cert/0",
        "repo/directory-client/trust/directory.pem#cert-0",
        "aws/123456789012/us-east-1/acm/certificate/43dac043-2a45-42ab-8cbf-edb0f264accc",
    }


def test_the_client_repo_depends_on_the_directory_certificate(lab_graph):
    assert locations(lab_graph, "depends-on", "ldap/localhost:1636/cert/0") == [
        "repo/directory-client/trust/directory.pem#cert-0"
    ]


def test_what_depends_on_the_cluster_issuer_and_its_ca(lab_graph):
    chain = [
        "k8s/pqc-lab/ns/shop/certificate/shop-tls",
        "k8s/pqc-lab/ns/shop/secret/shop-tls/cert/0",
        "k8s/pqc-lab/ns/shop/ingress/shop",
    ]
    assert locations(lab_graph, "depends-on", "k8s/pqc-lab/clusterissuer/lab-ca") == chain
    assert locations(
        lab_graph, "depends-on", "k8s/pqc-lab/ns/cert-manager/secret/lab-ca-keypair/cert/0"
    ) == ["k8s/pqc-lab/clusterissuer/lab-ca", *chain]


def test_what_depends_on_the_old_library(lab_graph):
    assert locations(lab_graph, "depends-on", "image/alpine:3.14/library/libcrypto1.1") == [
        "k8s/pqc-lab/ns/shop/pod/legacy-app"
    ]


def test_owners_are_unknown_except_where_the_engagement_declares_one(lab_graph):
    owners = {row[0]: row[1] for row in graph.run_query(lab_graph, "owners-by-risk")[1]}
    assert owners == {"unknown": 25, "@team-payments": 1}


def test_the_seeded_high_risk_items_rank_at_the_top():
    engagement = load_engagement(Path("engagements/lab/engagement.yaml"))
    policy = load_policy(engagement.policy_profile)
    result = run(engagement, policy)
    ranked = backlog(assess(result.findings, engagement, policy).findings)
    # Eight seeded items tie at the top score; the ninth is lower.
    top = {f.asset.location for f in ranked if f.score == 100.0}
    assert top == {
        "tls/localhost:8443/key-exchange",
        "repo/legacy/main.go#rsa-keygen-1",
        "aws/123456789012/us-east-1/elb/shop/listener/443/key-exchange",
        "aws/123456789012/us-east-1/kms/key/bdd640fb-0667-4ad1-9c80-317fa3b1799d",
        "repo/legacy/server.go#tls-groups-pinned-1",
        "repo/legacy/Dockerfile#go-pq-off-1",
        "repo/legacy/deploy/nginx.conf#tls-groups-1",
        "repo/legacy/deploy/sshd_config#ssh-kex-1",
    }
    assert {f.crypto.quantum_risk for f in ranked[:8]} == {"hndl"} and ranked[8].score < 100.0
    assert all(f.evidence and f.crypto.policy_rule and f.score > 0 for f in ranked)
    assert not any(f.crypto.quantum_risk in ("hybrid", "pqc", "pqc_ready") for f in ranked)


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


def test_the_second_engagement_runs_on_the_same_engine():
    from dataclasses import asdict

    from pqc.cbom import build_cbom
    from pqc.drift import compare, load_cbom
    from pqc.scoring import rank, score_findings

    engagement = load_engagement(Path("engagements/lab-perimeter/engagement.yaml"))
    policy = load_policy(engagement.policy_profile)
    result = run(engagement, policy)
    assert result.ok, [s for s in result.surfaces if s.status != "ok"]
    assert {f.collector for f in result.findings} == {"tls", "ldap"}
    assert len(result.findings) == 8
    top = rank(score_findings(result.findings, policy))[0]
    assert top.asset.location == "tls/localhost:8443/key-exchange" and top.score == 100.0
    drift = compare(
        load_cbom(Path("engagements/lab-perimeter/baseline/cbom.json")),
        build_cbom(result.findings, result.run_id),
        [asdict(s) for s in result.surfaces],
    )
    assert (drift.added, drift.removed, drift.not_compared) == ([], [], {})


AWS_PREFIX = "aws/123456789012/us-east-1"


def test_aws_findings_join_the_same_graph_report_and_cbom(tmp_path):
    from pqc.cbom import build_cbom
    from pqc.report import build_report
    from pqc.scoring import rank, score_findings

    engagement = load_engagement(Path("engagements/lab/engagement.yaml"))
    policy = load_policy(engagement.policy_profile)
    result = run(engagement, policy, only=["aws"])
    assert result.ok, result.surfaces
    kinds = sorted(
        f.asset.location.removeprefix(AWS_PREFIX + "/").split("/")[0] for f in result.findings
    )
    assert kinds == ["acm", "elb", "elb", "kms", "kms"]
    scored = rank(score_findings(result.findings, policy))
    classical = f"{AWS_PREFIX}/elb/shop/listener/443/key-exchange"
    assert scored[0].asset.location == classical and scored[0].score == 100.0
    assert "exposure" not in scored[0].score_detail.assumed

    db = tmp_path / "graph.db"
    graph.build(scored, db)
    assert locations(db, "internet-classical-kex") == [classical]
    certificate = next(f.asset.location for f in scored if "/acm/" in f.asset.location)
    assert classical in locations(db, "depends-on", certificate)
    assert certificate in locations(db, "long-lived-classical-certs")

    assert len(build_cbom(scored, result.run_id)["components"]) == 5
    text = build_report(engagement, result.run_id, result.surfaces, scored, [])
    assert "elb/shop/listener/443/key-exchange" in text


def test_an_accepted_finding_leaves_the_backlog_and_stays_everywhere_else(tmp_path):
    from datetime import date

    from pqc.accept import load_accepted
    from pqc.cbom import build_cbom
    from pqc.evaluate import evaluate, load_ground_truth
    from pqc.report import build_report

    engagement = load_engagement(Path("engagements/lab/engagement.yaml"))
    policy = load_policy(engagement.policy_profile)
    result = run(engagement, policy, only=["code"])
    assert result.ok, result.surfaces
    accepted = load_accepted(Path("engagements/lab/accepted.yaml"))
    assert len(accepted) == 1
    plain = assess(result.findings, engagement, policy).findings
    marked = assess(
        result.findings,
        engagement,
        policy,
        accepted=accepted,
        today=date(2026, 12, 6),
        examined={"code"},
    ).findings

    cache = "repo/payments/cache.py#md5-hash-1"
    assert cache in {f.asset.location for f in backlog(plain)}
    assert cache not in {f.asset.location for f in backlog(marked)}
    assert len(backlog(marked)) == len(backlog(plain)) - 1
    assert (
        build_cbom(marked, result.run_id)["components"]
        == build_cbom(plain, result.run_id)["components"]
    )
    items = [
        i for i in load_ground_truth(Path("evals/ground_truth.yaml")) if i["collector"] == "code"
    ]
    assert evaluate(marked, items).recall == evaluate(plain, items).recall == 1.0
    text = build_report(engagement, result.run_id, result.surfaces, marked, [])
    assert "## Accepted" in text and "it protects nothing" in text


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
        result.findings,
        engagement,
        policy,
        accepted=load_accepted(beside / "accepted.yaml"),
        commitments=load_commitments(beside / "commitments.yaml"),
        today=date(2026, 12, 6),
        examined={s.collector for s in result.surfaces},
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
    assert (
        "| 2026-11-30 | legacy maintainers | `code-key-generation` | `repo/legacy/main.go#rsa-keygen-1` |"
        in commitments
    )
    assert "## Signatures, certificates and identity" in text
