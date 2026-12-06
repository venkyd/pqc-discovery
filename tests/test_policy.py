import re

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
    ],
)
def test_classification(nist, algorithm, function, key_size, risk, rule):
    assert nist.classify(algorithm, function, key_size) == (risk, rule)


def test_algorithm_match_ignores_case(nist):
    assert nist.classify("x25519mlkem768", "key_exchange", None)[0] == "hybrid"
    assert nist.classify("rsa", "signature", 2048)[0] == "signature"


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


@pytest.mark.parametrize("size", [128, 192, 256, None])
def test_aes_of_any_size_is_adequate_under_the_nist_profile(nist, size):
    # NIST treats AES-128 as security category 1: acceptable against a quantum attacker.
    assert nist.classify("AES", "symmetric", size) == ("adequate", "nist/symmetric-aes")


def test_a_client_profile_can_require_aes_256(tmp_path):
    import yaml

    from pqc.resources import data_dir

    stock = yaml.safe_load((data_dir("policy") / "nist.yaml").read_text())
    at = next(i for i, rule in enumerate(stock["rules"]) if rule["id"] == "nist/symmetric-aes")
    stock["rules"].insert(
        at,
        {
            "id": "house/aes-256-required",
            "algorithms": ["AES"],
            "max_key_size": 255,
            "quantum_risk": "weakened",
        },
    )
    stock["profile"], stock["version"] = "house", "1"
    (tmp_path / "policy").mkdir()
    (tmp_path / "policy" / "house.yaml").write_text(yaml.safe_dump(stock))
    house = load_policy("house", beside=tmp_path)
    assert house.classify("AES", "symmetric", 128) == ("weakened", "house/aes-256-required")
    assert house.classify("AES", "symmetric", 256) == ("adequate", "nist/symmetric-aes")


def test_a_policy_says_which_version_and_content_it_is(nist, tmp_path):
    import yaml

    from pqc.resources import data_dir

    record = nist.record()
    assert record["profile"] == "nist" and re.fullmatch(r"\d{4}-\d{2}-\d{2}", record["version"])
    assert re.fullmatch(r"[0-9a-f]{12}", record["digest"])
    assert load_policy("nist").record() == record  # same file, same record

    stock = yaml.safe_load((data_dir("policy") / "nist.yaml").read_text())
    del stock["version"]
    stock["profile"] = "old"
    (tmp_path / "old.yaml").write_text(yaml.safe_dump(stock))
    old = load_policy("old", tmp_path).record()
    assert old["version"] == "unversioned" and old["digest"] != record["digest"]


@pytest.mark.parametrize("algorithm,size", [("3DES", 168), ("DES", 56), ("RC4", None)])
def test_a_broken_cipher_is_weakened_whatever_function_it_was_found_under(nist, algorithm, size):
    # Triage reports "encryption", never "symmetric".
    for function in ("symmetric", "encryption", "unknown"):
        assert nist.classify(algorithm, function, size) == ("weakened", "nist/broken-symmetric")


def _client_profile(tmp_path, name="house", **changes):
    import yaml

    from pqc.resources import data_dir

    data = yaml.safe_load((data_dir("policy") / "nist.yaml").read_text())
    data.update({"profile": name, "version": "1"}, **changes)
    (tmp_path / "policy").mkdir(exist_ok=True)
    (tmp_path / "policy" / f"{name}.yaml").write_text(yaml.safe_dump(data))
    return tmp_path


def test_a_policy_records_where_it_came_from(nist, tmp_path):
    assert nist.record()["source"] == "stock"
    house = load_policy("house", beside=_client_profile(tmp_path))
    assert house.record()["source"] == "beside the engagement file"


def test_a_client_profile_may_not_take_a_stock_name(tmp_path):
    with pytest.raises(PolicyError, match="stock profile"):
        load_policy("nist", beside=_client_profile(tmp_path, name="nist"))


def test_the_profile_inside_the_file_must_be_the_file_name(tmp_path):
    _client_profile(tmp_path, name="house", profile="nist")
    with pytest.raises(PolicyError, match="profile"):
        load_policy("house", beside=tmp_path)


@pytest.mark.parametrize("profile", ["nist\n", "a b", "x\x1b[31m"])
def test_a_profile_name_is_one_plain_word(profile):
    with pytest.raises(PolicyError):
        load_policy(profile)


def test_a_version_may_be_written_unquoted_and_must_be_plain(tmp_path):
    import datetime

    for written, read in [(datetime.date(2027, 1, 15), "2027-01-15"), (3, "3"), (1.2, "1.2")]:
        assert (
            load_policy("house", beside=_client_profile(tmp_path, version=written)).version == read
        )
    _client_profile(tmp_path, version="1\x1b[31m red")
    with pytest.raises(PolicyError, match="version"):
        load_policy("house", beside=tmp_path)
