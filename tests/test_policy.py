import pytest

from pqc.policy import PolicyError, load_policy


@pytest.fixture(scope="module")
def nist():
    return load_policy("nist")


@pytest.mark.parametrize(
    "algorithm,function,key_size,risk,rule",
    [
        ("RSA", "signature", 2048, "signature", "nist/classical-signature"),
        ("ECDSA", "signature", 256, "signature", "nist/classical-signature"),
        ("Ed25519", "signature", None, "signature", "nist/classical-signature"),
        ("RSA", "key_generation", 2048, "hndl", "nist/classical-key-establishment"),
        ("RSA", "encryption", 4096, "hndl", "nist/classical-key-establishment"),
        ("X25519", "key_exchange", None, "hndl", "nist/classical-key-establishment"),
        ("secp256r1", "key_exchange", None, "hndl", "nist/classical-key-establishment"),
        ("X25519MLKEM768", "key_exchange", None, "hybrid", "nist/hybrid-key-establishment"),
        ("ML-KEM-768", "key_exchange", None, "pqc", "nist/pqc-key-establishment"),
        ("ML-DSA-65", "signature", None, "pqc", "nist/pqc-signature"),
        ("AES", "symmetric", 128, "weakened", "nist/weak-symmetric"),
    ],
)
def test_classification(nist, algorithm, function, key_size, risk, rule):
    assert nist.classify(algorithm, function, key_size) == (risk, rule)


def test_algorithm_match_ignores_case(nist):
    assert nist.classify("x25519mlkem768", "key_exchange", None)[0] == "hybrid"
    assert nist.classify("rsa", "signature", 2048)[0] == "signature"


def test_aes_256_is_not_weakened(nist):
    assert nist.classify("AES", "symmetric", 256) == ("unknown", "nist/unmatched")


def test_aes_with_unknown_key_size_is_not_assumed_weak(nist):
    assert nist.classify("AES", "symmetric", None) == ("unknown", "nist/unmatched")


def test_unrecognised_algorithm_is_unknown(nist):
    assert nist.classify("unknown", "unknown", None) == ("unknown", "nist/unmatched")
    assert nist.classify("ROT13", "encryption", None) == ("unknown", "nist/unmatched")


def test_missing_profile_raises():
    with pytest.raises(PolicyError, match="nope"):
        load_policy("nope")


def test_invalid_profile_raises(tmp_path):
    (tmp_path / "bad.yaml").write_text("profile: bad\nrules:\n  - id: x\n")
    with pytest.raises(PolicyError, match="bad"):
        load_policy("bad", tmp_path)
