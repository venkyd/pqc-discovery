import pytest

from pqc import graph
from pqc.finding import Finding
from tests.helpers import finding_dict

FP = "ab" * 32


def cert(location, not_after="2036-01-01", algorithm="RSA", fingerprint=None, **over):
    certificate = {
        "not_before": "2026-01-01",
        "not_after": not_after,
        "issuer": "CN=x",
        "subject": "CN=x",
    }
    if fingerprint:
        certificate["fingerprint_sha256"] = fingerprint
    return finding_dict(location=location, algorithm=algorithm, certificate=certificate, **over)


def kex(location, algorithm="X25519", risk="hndl", exposure="unknown", owner="unknown"):
    return finding_dict(
        location=location,
        function="key_exchange",
        algorithm=algorithm,
        key_size=None,
        quantum_risk=risk,
        policy_rule="nist/classical-key-establishment"
        if risk == "hndl"
        else "nist/hybrid-key-establishment",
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
        kex(
            "tls/d:443/key-exchange", algorithm="X25519MLKEM768", risk="hybrid", exposure="internet"
        ),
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
        cert(
            "tls/e/cert/0",
            not_after="2040-01-01",
            algorithm="ML-DSA-65",
            key_size=None,
            quantum_risk="pqc",
            policy_rule="nist/pqc-signature",
        ),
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
            location="k8s/c/ns/shop/certificate/shop-tls",
            asset_type="certificate_config",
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
        collector="k8s",
        location="image/alpine:3.14/library/libcrypto1.1",
        function="library",
        algorithm="OpenSSL",
        key_size=None,
        quantum_risk="no_pqc_support",
        policy_rule="nist/openssl-pqc-since-3.5",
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
            "repo/directory-client/trust/directory.pem#cert-0",
            fingerprint=FP,
            collector="code",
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
        finding_dict(
            location="b",
            relations=[
                {"type": "depends_on", "target": "a"},
                {"type": "uses", "target": "nowhere"},
                {"type": "depends_on", "target": "fingerprint:" + "00" * 32},
            ],
        ),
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
        "internet-classical-kex",
        "long-lived-classical-certs",
        "depends-on",
        "owners-by-risk",
    }
    assert all(q.description for q in graph.QUERIES.values())
