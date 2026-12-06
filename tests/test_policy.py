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


@pytest.mark.parametrize(
    "name,version,risk,rule",
    [
        ("OpenSSL", "1.1.1t-r2", "no_pqc_support", "nist/openssl-pqc-since-3.5"),
        ("openssl", "3.4.9", "no_pqc_support", "nist/openssl-pqc-since-3.5"),
        ("OpenSSL", "3.5", "pqc_ready", "nist/openssl-pqc-since-3.5"),
        ("OpenSSL", "3.5.0", "pqc_ready", "nist/openssl-pqc-since-3.5"),
        ("OpenSSL", "3.10.1", "pqc_ready", "nist/openssl-pqc-since-3.5"),
        ("Go", "1.22", "no_pqc_support", "nist/go-pqc-since-1.24"),
        ("Go", "1.24.3", "pqc_ready", "nist/go-pqc-since-1.24"),
        ("LibreSSL", "3.9", "unknown", "nist/unmatched"),
        ("OpenSSL", "unknown", "unknown", "nist/unmatched"),
        ("OpenSSL", "", "unknown", "nist/unmatched"),
    ],
)
def test_library_classification(nist, name, version, risk, rule):
    assert nist.classify_library(name, version) == (risk, rule)


def test_library_rule_with_unparseable_version_is_rejected(tmp_path):
    (tmp_path / "bad.yaml").write_text(
        "profile: bad\n"
        "rules:\n  - {id: r, algorithms: [RSA], quantum_risk: hndl}\n"
        "libraries:\n  - {id: l, name: OpenSSL, pqc_since: soon}\n"
    )
    with pytest.raises(PolicyError, match="pqc_since"):
        load_policy("bad", tmp_path)


@pytest.mark.parametrize(
    "version,risk",
    [
        ("1:3.5.1-3.el10", "pqc_ready"),
        ("1:3.0.7-27.el9", "no_pqc_support"),
        ("2:1.1.1k-12.el8", "no_pqc_support"),
        ("0:3.5", "pqc_ready"),
    ],
)
def test_an_rpm_epoch_is_not_mistaken_for_the_version(nist, version, risk):
    assert nist.classify_library("OpenSSL", version)[0] == risk


def test_known_algorithms_are_sorted_unique_and_as_spelled(nist):
    names = nist.known_algorithms()
    assert names == sorted(set(names))
    for expected in ["RSA", "ECDSA", "ECDH", "X25519", "X25519MLKEM768", "ML-KEM-768", "AES"]:
        assert expected in names
    assert "unknown" not in names


@pytest.mark.parametrize(
    "algorithm,function,key_size,rule",
    [
        ("MD5", "hash", None, "nist/weak-hash"),
        ("SHA-1", "hash", None, "nist/weak-hash"),
        ("sha1", "hash", None, "nist/weak-hash"),
        ("RC4", "symmetric", None, "nist/broken-symmetric"),
        ("3DES", "symmetric", 168, "nist/broken-symmetric"),
        ("DES", "symmetric", 56, "nist/broken-symmetric"),
        ("AES", "symmetric", 128, "nist/weak-symmetric"),
    ],
)
def test_broken_ciphers_and_weak_hashes_are_weakened(nist, algorithm, function, key_size, rule):
    assert nist.classify(algorithm, function, key_size) == ("weakened", rule)


def test_strong_hashes_are_not_findings_of_the_policy(nist):
    assert nist.classify("SHA-256", "hash", None) == ("unknown", "nist/unmatched")


@pytest.mark.parametrize(
    "algorithm,function",
    [
        ("Kyber768", "key_exchange"),
        ("X25519Kyber768Draft00", "key_exchange"),
        ("Dilithium3", "signature"),
        ("SPHINCS+", "signature"),
        ("kyber", "unknown"),
    ],
)
def test_draft_pqc_names_are_pre_standard(nist, algorithm, function):
    assert nist.classify(algorithm, function, None) == ("pre_standard", "nist/pre-standard-pqc")
