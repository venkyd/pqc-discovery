from pathlib import Path

import pytest

from pqc.collectors import tls
from pqc.collectors.base import CollectorError
from pqc.engagement import Engagement, ScopeError

FIXTURES = Path("tests/fixtures/tls")


def by_location(drafts):
    return {d["asset"]["location"]: d for d in drafts}


def test_classical_endpoint():
    text = (FIXTURES / "classical.txt").read_text()
    drafts = by_location(tls.parse_handshake(text, "localhost:8443"))
    assert set(drafts) == {
        "tls/localhost:8443/key-exchange",
        "tls/localhost:8443/cert/0",
    }
    kex = drafts["tls/localhost:8443/key-exchange"]
    assert kex["asset"]["type"] == "tls_endpoint"
    assert kex["crypto"] == {
        "function": "key_exchange",
        "algorithm": "X25519",
        "key_size": None,
        "protocol": "TLS 1.3",
    }
    assert kex["confidence"] == "high"
    cert = drafts["tls/localhost:8443/cert/0"]
    assert cert["asset"]["type"] == "tls_certificate"
    assert cert["crypto"]["function"] == "signature"
    assert cert["crypto"]["algorithm"] == "RSA"
    assert cert["crypto"]["key_size"] == 2048
    assert cert["certificate"]["subject"] == "CN=classical.lab"
    assert cert["certificate"]["issuer"] == "CN=classical.lab"
    assert int(cert["certificate"]["not_after"][:4]) >= 2035
    assert cert["certificate"]["not_after"] in cert["evidence"]


def test_hybrid_endpoint():
    text = (FIXTURES / "hybrid.txt").read_text()
    drafts = by_location(tls.parse_handshake(text, "localhost:8444"))
    assert drafts["tls/localhost:8444/key-exchange"]["crypto"]["algorithm"] == "X25519MLKEM768"
    cert = drafts["tls/localhost:8444/cert/0"]
    assert cert["crypto"]["algorithm"] == "ECDSA"
    assert cert["crypto"]["key_size"] == 256
    assert cert["certificate"]["subject"] == "CN=hybrid.lab"


def test_no_key_material_in_drafts():
    for name, target in [("classical.txt", "localhost:8443"), ("hybrid.txt", "localhost:8444")]:
        drafts = tls.parse_handshake((FIXTURES / name).read_text(), target)
        assert "BEGIN" not in repr(drafts)


TLS12_ECDHE = """\
CONNECTED(00000003)
---
Server Temp Key: ECDH, prime256v1, 256 bits
---
New, TLSv1.2, Cipher is ECDHE-RSA-AES256-GCM-SHA384
"""

TLS12_X25519 = """\
Server Temp Key: X25519, 253 bits
New, TLSv1.2, Cipher is ECDHE-RSA-AES256-GCM-SHA384
"""

TLS12_STATIC_RSA = """\
New, TLSv1.2, Cipher is AES256-GCM-SHA384
"""

# OpenSSL 3.6 reports a classical TLS 1.3 group as "Peer Temp Key", not
# "Negotiated TLS1.3 group".
TLS13_PEER_TEMP_KEY = """\
Peer Temp Key: ECDH, prime256v1, 256 bits
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
"""


def test_tls13_group_reported_as_peer_temp_key():
    (kex,) = tls.parse_handshake(TLS13_PEER_TEMP_KEY, "h:1")
    assert kex["crypto"]["algorithm"] == "prime256v1"
    assert kex["crypto"]["protocol"] == "TLS 1.3"
    assert kex["confidence"] == "high"


@pytest.mark.parametrize(
    "text,algorithm",
    [
        (TLS12_ECDHE, "prime256v1"),
        (TLS12_X25519, "X25519"),
        (TLS12_STATIC_RSA, "RSA"),
    ],
)
def test_tls12_key_exchange(text, algorithm):
    (kex,) = tls.parse_handshake(text, "h:1")
    assert kex["crypto"]["algorithm"] == algorithm
    assert kex["crypto"]["protocol"] == "TLS 1.2"


def test_tls13_without_group_line_is_unknown_not_guessed():
    (kex,) = tls.parse_handshake("New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n", "h:1")
    assert kex["crypto"]["algorithm"] == "unknown"
    assert kex["confidence"] == "low"


@pytest.mark.parametrize(
    "text",
    [
        "",
        "connect:errno=61\n",
        "40E7:error:0A000410:SSL routines:ssl3_read_bytes:handshake failure\n",
        "New, (NONE), Cipher is (NONE)\n",
    ],
)
def test_failed_handshake_raises(text):
    with pytest.raises(CollectorError, match="h:1"):
        tls.parse_handshake(text, "h:1")


def test_unparseable_certificate_is_reported_as_unknown():
    text = (
        "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n"
        "Negotiated TLS1.3 group: X25519\n"
        "-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydA==\n-----END CERTIFICATE-----\n"
    )
    drafts = by_location(tls.parse_handshake(text, "h:1"))
    cert = drafts["tls/h:1/cert/0"]
    assert cert["crypto"]["algorithm"] == "unknown"
    assert cert["confidence"] == "low"
    assert "certificate" not in cert


@pytest.mark.parametrize(
    "text,version",
    [
        ("OpenSSL 3.6.0 1 Oct 2025 (Library: OpenSSL 3.6.0 1 Oct 2025)", (3, 6)),
        ("OpenSSL 3.5.1 1 Jul 2025", (3, 5)),
        ("OpenSSL 1.1.1w  11 Sep 2023", (1, 1)),
        ("LibreSSL 3.3.6", None),
        ("", None),
    ],
)
def test_parse_version(text, version):
    assert tls.parse_version(text) == version


def test_find_openssl_rejects_old_versions(monkeypatch):
    monkeypatch.delenv("PQC_OPENSSL", raising=False)
    monkeypatch.setattr(tls, "_version_of", lambda binary: (3, 3))
    with pytest.raises(CollectorError, match="3.5"):
        tls.find_openssl()


def test_find_openssl_rejects_libressl(monkeypatch):
    monkeypatch.delenv("PQC_OPENSSL", raising=False)
    monkeypatch.setattr(tls, "_version_of", lambda binary: None)
    with pytest.raises(CollectorError, match="3.5"):
        tls.find_openssl()


def test_find_openssl_prefers_env_override(monkeypatch):
    monkeypatch.setenv("PQC_OPENSSL", "/custom/openssl")
    monkeypatch.setattr(
        tls, "_version_of", lambda binary: (3, 6) if binary == "/custom/openssl" else None
    )
    assert tls.find_openssl() == "/custom/openssl"


def test_env_override_that_is_too_old_is_an_error_not_a_fallback(monkeypatch):
    monkeypatch.setenv("PQC_OPENSSL", "/custom/openssl")
    monkeypatch.setattr(
        tls, "_version_of", lambda binary: (3, 0) if binary == "/custom/openssl" else (3, 6)
    )
    with pytest.raises(CollectorError, match="/custom/openssl"):
        tls.find_openssl()


def engagement(targets):
    return Engagement.model_validate(
        {
            "name": "lab",
            "tier": "small",
            "policy_profile": "nist",
            "model_mode": "off",
            "scope": {"tls": targets},
            "collectors": ["tls"],
        }
    )


def test_collector_refuses_out_of_scope_target(monkeypatch):
    called = []
    monkeypatch.setattr(tls, "find_openssl", lambda: "openssl")
    monkeypatch.setattr(tls, "probe", lambda *a, **k: called.append(a) or "")
    with pytest.raises(ScopeError):
        list(tls.TlsCollector().collect(["example.com:443"], engagement(["localhost:8443"])))
    assert called == []


def test_collector_probes_and_parses(monkeypatch):
    text = (FIXTURES / "classical.txt").read_text()
    monkeypatch.setattr(tls, "find_openssl", lambda: "openssl")
    monkeypatch.setattr(tls, "probe", lambda binary, target, timeout=10: text)
    drafts = list(tls.TlsCollector().collect(["localhost:8443"], engagement(["localhost:8443"])))
    assert len(drafts) == 2


def test_probe_timeout_raises_collector_error(monkeypatch):
    def boom(*args, **kwargs):
        raise tls.subprocess.TimeoutExpired(cmd="openssl", timeout=1)

    monkeypatch.setattr(tls.subprocess, "run", boom)
    with pytest.raises(CollectorError, match="timed out"):
        tls.probe("openssl", "localhost:8443", timeout=1)


@pytest.mark.lab
def test_unreachable_endpoint_fails_cleanly():
    binary = tls.find_openssl()
    with pytest.raises(CollectorError, match="localhost:1"):
        tls.parse_handshake(tls.probe(binary, "localhost:1"), "localhost:1")


def test_probe_offers_the_common_classical_groups_after_hybrid():
    groups = tls.OFFERED_GROUPS.replace("?", "").split(":")
    assert groups[0] == "X25519MLKEM768"
    for needed in ["X25519", "secp256r1", "secp384r1", "secp521r1", "ffdhe2048"]:
        assert needed in groups


GROUP_MISMATCH = """\
CONNECTED(00000003)
40E7C1F801000000:error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:ssl/record/rec_layer_s3.c:916:SSL alert number 40
---
no peer certificate available
---
New, (NONE), Cipher is (NONE)
This TLS version forbids renegotiation.
---
40E7C1F801000000:error:0A000197:SSL routines:SSL_shutdown:shutdown while in init:ssl/ssl_lib.c:2824:
"""


def test_failure_reason_names_the_first_error_not_the_last_line():
    with pytest.raises(CollectorError, match="handshake failure"):
        tls.parse_handshake(GROUP_MISMATCH, "h:1")


def test_certificate_drafts_carry_a_fingerprint():
    drafts = by_location(
        tls.parse_handshake((FIXTURES / "classical.txt").read_text(), "localhost:8443")
    )
    fingerprint = drafts["tls/localhost:8443/cert/0"]["certificate"]["fingerprint_sha256"]
    assert len(fingerprint) == 64 and int(fingerprint, 16) >= 0


def test_location_prefix_and_environment_can_be_set():
    text = (FIXTURES / "classical.txt").read_text()
    drafts = tls.parse_handshake(text, "localhost:1636", prefix="ldap", environment="directory")
    assert {d["asset"]["location"] for d in drafts} == {
        "ldap/localhost:1636/key-exchange",
        "ldap/localhost:1636/cert/0",
    }
    assert {d["asset"]["environment"] for d in drafts} == {"directory"}


def test_handshake_completed():
    assert tls.handshake_completed((FIXTURES / "hybrid.txt").read_text())
    assert not tls.handshake_completed("New, (NONE), Cipher is (NONE)\n")
    assert not tls.handshake_completed("connect:errno=61\n")


def test_probe_adds_starttls_only_when_asked(monkeypatch):
    calls = []

    class Done:
        stdout = ""
        stderr = ""

    monkeypatch.setattr(tls.subprocess, "run", lambda argv, **k: calls.append(argv) or Done())
    tls.probe("openssl", "localhost:1389")
    tls.probe("openssl", "localhost:1389", starttls="ldap")
    assert "-starttls" not in calls[0]
    assert calls[1][calls[1].index("-starttls") + 1] == "ldap"
    assert calls[1][calls[1].index("-connect") + 1] == "localhost:1389"
