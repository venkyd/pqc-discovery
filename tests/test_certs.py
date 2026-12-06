import hashlib
import re
import ssl

from pqc.certs import certificate_draft, pem_certificates
from tests.helpers import make_cert_pem

FAKE_KEY = (
    "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n"
)


def draft(pem, **over):
    args = dict(location="x/cert/0", name="fallback", environment="network", described_as="0 of x")
    args.update(over)
    return certificate_draft(pem, **args)


def test_rsa_certificate():
    pem = make_cert_pem("rsa", cn="shop.lab")
    d = draft(pem)
    assert d["asset"] == {
        "type": "tls_certificate",
        "name": "CN=shop.lab",
        "environment": "network",
        "location": "x/cert/0",
    }
    assert d["crypto"] == {"function": "signature", "algorithm": "RSA", "key_size": 2048}
    assert d["certificate"]["subject"] == "CN=shop.lab"
    assert d["certificate"]["issuer"] == "CN=shop.lab"
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", d["certificate"]["not_after"])
    assert d["evidence"] == f"certificate 0 of x, not_after {d['certificate']['not_after']}"
    assert d["confidence"] == "high"


def test_fingerprint_is_sha256_of_the_der_encoding():
    pem = make_cert_pem()
    expected = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
    assert draft(pem)["certificate"]["fingerprint_sha256"] == expected


def test_ecdsa_certificate():
    d = draft(make_cert_pem("ec"))
    assert (d["crypto"]["algorithm"], d["crypto"]["key_size"]) == ("ECDSA", 256)


def test_protocol_is_recorded_only_when_given():
    assert "protocol" not in draft(make_cert_pem())["crypto"]
    assert draft(make_cert_pem(), protocol="TLS 1.3")["crypto"]["protocol"] == "TLS 1.3"


def test_unparseable_block_is_unknown_not_an_error():
    d = draft("-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydA==\n-----END CERTIFICATE-----")
    assert d["crypto"]["algorithm"] == "unknown"
    assert d["confidence"] == "low"
    assert d["asset"]["name"] == "fallback"
    assert "certificate" not in d
    assert d["evidence"] == "certificate 0 of x could not be parsed"


def test_only_certificate_blocks_are_extracted():
    one, two = make_cert_pem(cn="a"), make_cert_pem(cn="b")
    text = f"junk\n{one}{FAKE_KEY}{two}trailing"
    blocks = pem_certificates(text)
    assert len(blocks) == 2
    assert all("PRIVATE KEY" not in b for b in blocks)
    assert [draft(b)["certificate"]["subject"] for b in blocks] == ["CN=a", "CN=b"]


def test_no_blocks():
    assert pem_certificates("") == []
    assert pem_certificates(FAKE_KEY) == []


def test_draft_holds_no_pem_text():
    assert "BEGIN" not in repr(draft(make_cert_pem()))
