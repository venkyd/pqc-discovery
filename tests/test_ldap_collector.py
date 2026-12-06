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
            "name": "lab",
            "tier": "small",
            "policy_profile": "nist",
            "model_mode": "off",
            "scope": {"ldap": targets},
            "collectors": ["ldap"],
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
    assert {(d["crypto"]["algorithm"], d["crypto"]["key_size"]) for d in certs.values()} == {
        ("RSA", 2048)
    }
    assert certs["ldap/localhost:1636/cert/0"]["evidence"].endswith("(LDAPS)")
    assert certs["ldap/localhost:1389/cert/0"]["evidence"].endswith("(StartTLS)")
    fingerprints = {d["certificate"]["fingerprint_sha256"] for d in certs.values()}
    assert len(fingerprints) == 1
