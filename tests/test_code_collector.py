import os
import re
from pathlib import Path

import pytest

from pqc.collectors import code
from pqc.collectors.base import CollectorError
from pqc.engagement import Engagement, ScopeError
from tests.helpers import make_cert_pem

_CAPTURE_NAMES = {"$BITS": "key_size", "$ALG": "jwt_alg"}


def result(path, line, slug, metavars=None, **pqc):
    """A Semgrep result. Captured values arrive in the message as [name=value]."""
    meta = {"slug": slug, "function": "key_generation", "confidence": "high"}
    meta.update(pqc)
    captures = "".join(
        f" [{_CAPTURE_NAMES[name]}={value}]" for name, value in (metavars or {}).items()
    )
    return {
        "check_id": f"rules.{slug}",
        "path": path,
        "start": {"line": line, "col": 1},
        "end": {"line": line, "col": 10},
        "extra": {"message": f"m{captures}", "metadata": {"pqc": meta}},
    }


def test_parses_key_size_from_metavariable():
    output = {
        "results": [result("repo/keys.py", 6, "rsa-keygen", {"$BITS": "2048"}, algorithm="RSA")]
    }
    (draft,) = code.parse_semgrep(output, "repo")
    assert draft == {
        "asset": {
            "type": "source_code",
            "name": "keys.py",
            "environment": "code",
            "location": "repo/repo/keys.py#rsa-keygen-1",
        },
        "crypto": {"function": "key_generation", "algorithm": "RSA", "key_size": 2048},
        "evidence": "repo/repo/keys.py:6: m [key_size=2048]",
        "confidence": "high",
    }


def test_non_literal_key_size_becomes_none():
    output = {
        "results": [
            result("repo/keys.py", 6, "rsa-keygen", {"$BITS": "settings.KEY_BITS"}, algorithm="RSA")
        ]
    }
    (draft,) = code.parse_semgrep(output, "repo")
    assert draft["crypto"]["key_size"] is None


@pytest.mark.parametrize(
    "alg,algorithm,key_size",
    [
        ("ES256", "ECDSA", 256),
        ("ES512", "ECDSA", 521),
        ("RS256", "RSA", None),
        ("PS384", "RSA", None),
        ('"ES256"', "ECDSA", 256),
        ("HS256", "unknown", None),
    ],
)
def test_jwt_algorithm_mapping(alg, algorithm, key_size):
    output = {
        "results": [
            result(
                "repo/tokens.js",
                4,
                "jwt-sign-alg",
                {"$ALG": alg},
                function="signature",
                algorithm_from="jwt_alg",
            )
        ]
    }
    (draft,) = code.parse_semgrep(output, "repo")
    assert draft["crypto"]["algorithm"] == algorithm
    assert draft["crypto"]["key_size"] == key_size
    assert draft["crypto"]["function"] == "signature"


def test_occurrences_are_numbered_per_file_and_rule_in_line_order():
    output = {
        "results": [
            result("repo/a.py", 30, "rsa-keygen", algorithm="RSA"),
            result("repo/a.py", 10, "rsa-keygen", algorithm="RSA"),
            result("repo/b.py", 5, "rsa-keygen", algorithm="RSA"),
        ]
    }
    drafts = code.parse_semgrep(output, "repo")
    assert [(d["asset"]["location"], d["evidence"].split(":")[1]) for d in drafts] == [
        ("repo/repo/a.py#rsa-keygen-1", "10"),
        ("repo/repo/a.py#rsa-keygen-2", "30"),
        ("repo/repo/b.py#rsa-keygen-1", "5"),
    ]


def test_location_survives_lines_moving():
    before = {"results": [result("repo/a.py", 10, "rsa-keygen", algorithm="RSA")]}
    after = {"results": [result("repo/a.py", 42, "rsa-keygen", algorithm="RSA")]}
    assert (
        code.parse_semgrep(before, "repo")[0]["asset"]["location"]
        == code.parse_semgrep(after, "repo")[0]["asset"]["location"]
    )


def test_results_without_pqc_metadata_are_ignored():
    other = result("repo/a.py", 1, "x", algorithm="RSA")
    other["extra"]["metadata"] = {"category": "style"}
    assert code.parse_semgrep({"results": [other]}, "repo") == []


def test_no_results_gives_no_drafts():
    assert code.parse_semgrep({"results": []}, "repo") == []
    assert code.parse_semgrep({}, "repo") == []


def test_symlink_pointing_outside_the_repo_is_not_reported(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("x = 1\n")
    (repo / "link.py").symlink_to(outside)
    (repo / "real.py").write_text("x = 1\n")
    output = {
        "results": [
            result(str(repo / "link.py"), 1, "rsa-keygen", algorithm="RSA"),
            result(str(repo / "real.py"), 1, "rsa-keygen", algorithm="RSA"),
        ]
    }
    drafts = code.parse_semgrep(output, str(repo))
    assert [d["asset"]["name"] for d in drafts] == ["real.py"]


def test_missing_semgrep_binary_raises(monkeypatch, tmp_path):
    monkeypatch.setattr(code.shutil, "which", lambda name: None)
    monkeypatch.setattr(code.sys, "executable", str(tmp_path / "python"))  # nothing beside it
    with pytest.raises(CollectorError, match="semgrep"):
        code.run_semgrep("lab/repos/payments")


def test_semgrep_failure_raises_with_reason(monkeypatch):
    class Done:
        returncode = 2
        stdout = ""
        stderr = "line one\nfatal: invalid configuration"

    monkeypatch.setattr(code.shutil, "which", lambda name: "/usr/bin/semgrep")
    monkeypatch.setattr(code.subprocess, "run", lambda *a, **k: Done())
    with pytest.raises(CollectorError, match="invalid configuration"):
        code.run_semgrep("lab/repos/payments")


def test_semgrep_non_json_output_raises(monkeypatch):
    class Done:
        returncode = 0
        stdout = "not json"
        stderr = ""

    monkeypatch.setattr(code.shutil, "which", lambda name: "/usr/bin/semgrep")
    monkeypatch.setattr(code.subprocess, "run", lambda *a, **k: Done())
    with pytest.raises(CollectorError, match="JSON"):
        code.run_semgrep("lab/repos/payments")


def lab_engagement(repos):
    return Engagement.model_validate(
        {
            "name": "lab",
            "tier": "small",
            "policy_profile": "nist",
            "model_mode": "off",
            "scope": {"repos": repos},
            "collectors": ["code"],
        }
    )


def test_collector_refuses_out_of_scope_repo(tmp_path):
    scoped = tmp_path / "scoped"
    other = tmp_path / "other"
    scoped.mkdir()
    other.mkdir()
    eng = lab_engagement([str(scoped)])
    with pytest.raises(ScopeError):
        list(code.CodeCollector().collect([str(other)], eng))


LAB_REPOS = ["lab/repos/payments", "lab/repos/auth", "lab/repos/legacy"]


@pytest.mark.semgrep
def test_real_semgrep_finds_every_seed_and_no_decoy():
    eng = lab_engagement(LAB_REPOS)
    drafts = list(code.CodeCollector().collect(LAB_REPOS, eng))
    found = {
        d["asset"]["location"]: (
            d["crypto"]["algorithm"],
            d["crypto"].get("key_size"),
            d["confidence"],
        )
        for d in drafts
    }
    assert found == {
        "repo/payments/keys.py#rsa-keygen-1": ("RSA", 2048, "high"),
        "repo/payments/vault.py#dynamic-crypto-import-1": ("unknown", None, "low"),
        "repo/auth/tokens.js#jwt-sign-alg-1": ("ECDSA", 256, "high"),
        "repo/auth/config.js#jwt-alg-constant-1": ("RSA", None, "medium"),
        "repo/legacy/main.go#rsa-keygen-1": ("RSA", 2048, "high"),
        "repo/legacy/go.mod#go-toolchain": ("Go", None, "medium"),
        "repo/payments/cache.py#md5-hash-1": ("MD5", None, "medium"),
        "repo/auth/session.js#aes-128-cipher-1": ("AES", 128, "high"),
        "repo/legacy/digest.go#sha1-hash-1": ("SHA-1", None, "medium"),
        "repo/legacy/server.go#tls-groups-pinned-1": ("ECDH", None, "medium"),
        "repo/legacy/Dockerfile#go-pq-off-1": ("ECDH", None, "medium"),
        "repo/legacy/deploy/nginx.conf#tls-groups-1": ("prime256v1", None, "medium"),
        "repo/legacy/deploy/nginx.conf#tls-groups-2": ("X25519MLKEM768", None, "medium"),
        "repo/legacy/deploy/nginx.conf#tls-groups-3": ("X25519Kyber768Draft00", None, "medium"),
        "repo/legacy/deploy/sshd_config#ssh-kex-1": ("X25519", None, "medium"),
    }
    evidence = {d["asset"]["name"]: d["evidence"] for d in drafts}
    assert evidence["keys.py"] == "repo/payments/keys.py:6: RSA key generation [key_size=2048]"


@pytest.mark.semgrep
def test_real_semgrep_on_repo_with_nothing_to_scan(tmp_path):
    repo = tmp_path / "docs-only"
    repo.mkdir()
    (repo / "README.md").write_text("# nothing here mentions RSA in code\n")
    eng = lab_engagement([str(repo)])
    assert list(code.CodeCollector().collect([str(repo)], eng)) == []


def test_evidence_is_rule_text_not_source_text():
    output = {"results": [result("repo/a.py", 3, "rsa-keygen", {"$BITS": "2048"}, algorithm="RSA")]}
    (draft,) = code.parse_semgrep(output, "repo")
    assert draft["evidence"] == "repo/repo/a.py:3: m [key_size=2048]"


def test_capture_values_that_are_not_plain_tokens_are_masked_in_evidence():
    output = {
        "results": [
            result(
                "repo/a.py",
                3,
                "rsa-keygen",
                {"$BITS": 'load("-----BEGIN RSA PRIVATE KEY-----")'},
                algorithm="RSA",
            )
        ]
    }
    (draft,) = code.parse_semgrep(output, "repo")
    assert draft["evidence"] == "repo/repo/a.py:3: m [key_size=?]"
    assert "PRIVATE KEY" not in repr(draft)


def test_location_does_not_depend_on_how_the_repo_path_is_spelled(tmp_path, monkeypatch):
    repo = tmp_path / "checkout-123" / "payments"
    repo.mkdir(parents=True)
    absolute = {"results": [result(str(repo / "src" / "a.py"), 3, "rsa-keygen", algorithm="RSA")]}
    monkeypatch.chdir(tmp_path / "checkout-123")
    relative = {"results": [result("payments/src/a.py", 3, "rsa-keygen", algorithm="RSA")]}
    dotted = {"results": [result("./payments/src/a.py", 3, "rsa-keygen", algorithm="RSA")]}
    locations = {
        code.parse_semgrep(absolute, str(repo))[0]["asset"]["location"],
        code.parse_semgrep(relative, "payments")[0]["asset"]["location"],
        code.parse_semgrep(dotted, "./payments")[0]["asset"]["location"],
    }
    assert locations == {"repo/payments/src/a.py#rsa-keygen-1"}
    assert "checkout-123" not in repr(code.parse_semgrep(absolute, str(repo)))


def test_semgrep_is_given_an_absolute_path_so_a_repo_name_cannot_be_read_as_a_flag(
    tmp_path, monkeypatch
):
    seen = {}

    class Done:
        returncode = 0
        stdout = '{"results": []}'
        stderr = ""

    def fake_run(argv, **kwargs):
        seen["argv"] = argv
        return Done()

    monkeypatch.chdir(tmp_path)
    (tmp_path / "--version").mkdir()
    monkeypatch.setattr(code.shutil, "which", lambda name: "/usr/bin/semgrep")
    monkeypatch.setattr(code.subprocess, "run", fake_run)
    code.run_semgrep("--version")
    assert seen["argv"][-1] == str((tmp_path / "--version").resolve())
    assert "--version" not in seen["argv"]


def test_unscanned_sources_lists_source_files_semgrep_skipped(tmp_path):
    repo = tmp_path / "svc"
    (repo / "src").mkdir(parents=True)
    (repo / "tests").mkdir()
    (repo / "src" / "a.py").write_text("")
    (repo / "tests" / "t.py").write_text("")
    (repo / "README.md").write_text("")
    output = {"paths": {"scanned": [str(repo / "src" / "a.py")]}}
    assert code.unscanned_sources(output, str(repo)) == ["tests/t.py"]


def test_unscanned_sources_is_empty_when_everything_was_scanned(tmp_path):
    repo = tmp_path / "svc"
    repo.mkdir()
    (repo / "a.go").write_text("")
    assert code.unscanned_sources({"paths": {"scanned": [str(repo / "a.go")]}}, str(repo)) == []


@pytest.mark.semgrep
def test_inline_key_material_never_reaches_a_draft(tmp_path):
    repo = tmp_path / "leaky"
    repo.mkdir()
    (repo / "t.js").write_text(
        'const jwt = require("jsonwebtoken");\n'
        'const t = jwt.sign(payload, "-----BEGIN RSA PRIVATE KEY-----\\nMIIEowIBAAKCAQEA", '
        '{ algorithm: "RS256" });\n'
    )
    drafts = list(code.CodeCollector().collect([str(repo)], lab_engagement([str(repo)])))
    assert len(drafts) == 1
    assert "PRIVATE KEY" not in repr(drafts)
    assert "MIIE" not in repr(drafts)


@pytest.mark.semgrep
def test_files_semgrep_skips_are_reported_as_a_warning(tmp_path, caplog):
    repo = tmp_path / "svc"
    (repo / "tests").mkdir(parents=True)
    (repo / "tests" / "t.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
    )
    with caplog.at_level("WARNING", logger="pqc.collector"):
        list(code.CodeCollector().collect([str(repo)], lab_engagement([str(repo)])))
    assert "tests/t.py" in caplog.text
    assert "not scanned" in caplog.text


FAKE_KEY = (
    "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n"
)


def test_certificate_file_becomes_a_finding_with_a_fingerprint_relation(tmp_path):
    repo = tmp_path / "client"
    (repo / "trust").mkdir(parents=True)
    (repo / "trust" / "directory.pem").write_text(make_cert_pem(cn="directory.lab"))
    (draft,) = code.scan_certificate_files(str(repo))
    assert draft["asset"]["location"] == "repo/client/trust/directory.pem#cert-0"
    assert draft["asset"]["environment"] == "code"
    assert draft["asset"]["name"] == "CN=directory.lab"
    assert (draft["crypto"]["algorithm"], draft["crypto"]["key_size"]) == ("RSA", 2048)
    fingerprint = draft["certificate"]["fingerprint_sha256"]
    assert draft["relations"] == [{"type": "depends_on", "target": f"fingerprint:{fingerprint}"}]


def test_a_key_in_the_same_file_is_never_read_into_a_draft(tmp_path):
    repo = tmp_path / "client"
    repo.mkdir()
    (repo / "bundle.pem").write_text(FAKE_KEY + make_cert_pem() + FAKE_KEY)
    drafts = code.scan_certificate_files(str(repo))
    assert len(drafts) == 1
    assert "PRIVATE KEY" not in repr(drafts)
    assert "MIIEvQ" not in repr(drafts)


def test_key_only_file_yields_nothing(tmp_path):
    repo = tmp_path / "client"
    repo.mkdir()
    (repo / "server.pem").write_text(FAKE_KEY)
    assert code.scan_certificate_files(str(repo)) == []


def test_several_certificates_in_one_file_are_numbered(tmp_path):
    repo = tmp_path / "client"
    repo.mkdir()
    (repo / "chain.crt").write_text(make_cert_pem(cn="leaf") + make_cert_pem("ec", cn="root"))
    drafts = code.scan_certificate_files(str(repo))
    assert [d["asset"]["location"] for d in drafts] == [
        "repo/client/chain.crt#cert-0",
        "repo/client/chain.crt#cert-1",
    ]
    assert [d["crypto"]["algorithm"] for d in drafts] == ["RSA", "ECDSA"]


def test_certificate_scan_skips_git_dir_other_suffixes_symlinks_and_huge_files(tmp_path):
    repo = tmp_path / "client"
    (repo / ".git").mkdir(parents=True)
    pem = make_cert_pem()
    (repo / ".git" / "x.pem").write_text(pem)
    (repo / "notes.txt").write_text(pem)
    outside = tmp_path / "outside.pem"
    outside.write_text(pem)
    (repo / "link.pem").symlink_to(outside)
    (repo / "huge.pem").write_text(pem + "#" * 1_100_000)
    assert code.scan_certificate_files(str(repo)) == []


def test_unparseable_certificate_file_is_reported_as_unknown(tmp_path):
    repo = tmp_path / "client"
    repo.mkdir()
    (repo / "bad.pem").write_text(
        "-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydA==\n-----END CERTIFICATE-----\n"
    )
    (draft,) = code.scan_certificate_files(str(repo))
    assert draft["crypto"]["algorithm"] == "unknown"
    assert "relations" not in draft


def test_go_mod_toolchain_becomes_a_library_draft(tmp_path):
    repo = tmp_path / "legacy"
    (repo / "tools").mkdir(parents=True)
    (repo / "go.mod").write_text("module example.com/legacy\n\ngo 1.22\n")
    (repo / "tools" / "go.mod").write_text("module example.com/tools\n\ngo 1.24.3\n")
    drafts = code.scan_go_mod(str(repo))
    assert [d["asset"]["location"] for d in drafts] == [
        "repo/legacy/go.mod#go-toolchain",
        "repo/legacy/tools/go.mod#go-toolchain",
    ]
    first = drafts[0]
    assert first["asset"]["type"] == "library"
    assert first["crypto"] == {"function": "library", "algorithm": "Go"}
    assert first["library"] == {"name": "Go", "version": "1.22", "package": "go"}
    assert first["confidence"] == "medium"
    assert "go 1.22" in first["evidence"]
    assert drafts[1]["library"]["version"] == "1.24.3"


def test_go_mod_without_a_go_directive_yields_nothing(tmp_path):
    repo = tmp_path / "legacy"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/legacy\n")
    assert code.scan_go_mod(str(repo)) == []


WEAK_PY = """import hashlib
from Crypto.Cipher import DES3, ARC4
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import algorithms

def f(b, k):
    hashlib.md5(b).hexdigest()
    hashlib.sha1(b)
    hashlib.new("md5", b)
    hashlib.sha256(b)
    hashes.SHA1()
    hashes.SHA256()
    DES3.new(k, DES3.MODE_CBC)
    ARC4.new(k)
    algorithms.TripleDES(k)
    algorithms.AES(k)
"""
WEAK_JS = """const crypto = require("crypto");
crypto.createHash("md5").update("x");
crypto.createHash("sha256");
crypto.createHmac("sha1", key);
crypto.createCipheriv("aes-128-cbc", key, iv);
crypto.createCipheriv("aes-256-gcm", key, iv);
crypto.createDecipheriv("des-ede3-cbc", key, iv);
crypto.createCipheriv("rc4", key, null);
"""
WEAK_GO = """package main

import (
	"crypto/des"
	"crypto/md5"
	"crypto/rc4"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
)

func main() {
	_ = md5.Sum([]byte("x"))
	_ = sha1.New()
	_ = sha256.New()
	_, _ = des.NewTripleDESCipher(nil)
	_, _ = des.NewCipher(nil)
	_, _ = rc4.NewCipher(nil)
	_ = &tls.Config{MinVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}
	_ = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
	_ = &tls.Config{MinVersion: tls.VersionTLS13}
}
"""


@pytest.mark.semgrep
def test_weak_hashes_broken_ciphers_and_pinned_curves_are_found_and_strong_ones_are_not(tmp_path):
    repo = tmp_path / "svc"
    repo.mkdir()
    (repo / "a.py").write_text(WEAK_PY)
    (repo / "b.js").write_text(WEAK_JS)
    (repo / "c.go").write_text(WEAK_GO)
    drafts = code.parse_semgrep(code.run_semgrep(str(repo)), str(repo))
    found = {
        d["asset"]["location"].removeprefix("repo/svc/"): (
            d["crypto"]["function"],
            d["crypto"]["algorithm"],
            d["crypto"]["key_size"],
            d["confidence"],
        )
        for d in drafts
    }
    assert found == {
        "a.py#md5-hash-1": ("hash", "MD5", None, "medium"),
        "a.py#md5-hash-2": ("hash", "MD5", None, "medium"),
        "a.py#sha1-hash-1": ("hash", "SHA-1", None, "medium"),
        "a.py#sha1-hash-2": ("hash", "SHA-1", None, "medium"),
        "a.py#3des-cipher-1": ("symmetric", "3DES", 168, "high"),
        "a.py#3des-cipher-2": ("symmetric", "3DES", 168, "high"),
        "a.py#rc4-cipher-1": ("symmetric", "RC4", None, "high"),
        "b.js#md5-hash-1": ("hash", "MD5", None, "medium"),
        "b.js#aes-128-cipher-1": ("symmetric", "AES", 128, "high"),
        "b.js#3des-cipher-1": ("symmetric", "3DES", 168, "high"),
        "b.js#rc4-cipher-1": ("symmetric", "RC4", None, "high"),
        "c.go#md5-hash-1": ("hash", "MD5", None, "medium"),
        "c.go#sha1-hash-1": ("hash", "SHA-1", None, "medium"),
        "c.go#3des-cipher-1": ("symmetric", "3DES", 168, "high"),
        "c.go#des-cipher-1": ("symmetric", "DES", 56, "high"),
        "c.go#rc4-cipher-1": ("symmetric", "RC4", None, "high"),
        "c.go#tls-groups-pinned-1": ("key_exchange", "ECDH", None, "medium"),
    }
    assert all("md5(" not in d["evidence"] and "createHash" not in d["evidence"] for d in drafts)


def config_repo(tmp_path, files):
    repo = tmp_path / "ops"
    for name, text in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return str(repo)


def config_found(drafts):
    return {d["asset"]["location"].removeprefix("repo/ops/"): d for d in drafts}


def test_an_nginx_curve_list_without_a_hybrid_group_is_classical(tmp_path):
    repo = config_repo(
        tmp_path,
        {
            "deploy/nginx.conf": (
                "server {\n  listen 443 ssl;\n  ssl_ecdh_curve prime256v1:secp384r1;\n}\n"
                "server {\n  ssl_ecdh_curve X25519MLKEM768:X25519;\n}\n"
                "server {\n  ssl_ecdh_curve X25519Kyber768Draft00:X25519;\n}\n"
                "# ssl_ecdh_curve secp521r1;\n"
            )
        },
    )
    found = config_found(code.scan_config_files(repo))
    assert {k: v["crypto"]["algorithm"] for k, v in found.items()} == {
        "deploy/nginx.conf#tls-groups-1": "prime256v1",
        "deploy/nginx.conf#tls-groups-2": "X25519MLKEM768",
        "deploy/nginx.conf#tls-groups-3": "X25519Kyber768Draft00",
    }
    first = found["deploy/nginx.conf#tls-groups-1"]
    assert first["asset"] == {
        "type": "other",
        "name": "nginx.conf",
        "environment": "code",
        "location": "repo/ops/deploy/nginx.conf#tls-groups-1",
    }
    assert first["crypto"] == {
        "function": "key_exchange",
        "algorithm": "prime256v1",
        "key_size": None,
        "protocol": "TLS",
    }
    assert first["evidence"] == (
        "repo/ops/deploy/nginx.conf:3: ssl_ecdh_curve pins key exchange to prime256v1, secp384r1"
    )
    assert first["confidence"] == "medium"


@pytest.mark.parametrize(
    "line,algorithm",
    [
        ("KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256", "X25519"),
        ("KexAlgorithms ecdh-sha2-nistp384", "ECDH"),
        ("kexalgorithms diffie-hellman-group14-sha256", "DH"),
        ("KexAlgorithms mlkem768x25519-sha256,curve25519-sha256", "X25519MLKEM768"),
        ("KexAlgorithms ^curve25519-sha256", "X25519"),
        ("KexAlgorithms sntrup761x25519-sha512", "sntrup761x25519-sha512"),
    ],
)
def test_a_pinned_ssh_key_exchange_list_names_its_algorithm(tmp_path, line, algorithm):
    repo = config_repo(tmp_path, {"sshd_config": f"Port 22\n{line}\n"})
    (draft,) = code.scan_config_files(repo)
    assert draft["asset"]["location"] == "repo/ops/sshd_config#ssh-kex-1"
    assert (draft["crypto"]["algorithm"], draft["crypto"]["protocol"]) == (algorithm, "SSH")
    assert draft["evidence"].startswith("repo/ops/sshd_config:2: KexAlgorithms pins key exchange")


@pytest.mark.parametrize(
    "line",
    [
        "KexAlgorithms +diffie-hellman-group1-sha1",
        "KexAlgorithms -curve25519-sha256",
        "# KexAlgorithms curve25519-sha256",
    ],
)
def test_an_ssh_line_that_does_not_pin_the_list_is_not_a_finding(tmp_path, line):
    assert code.scan_config_files(config_repo(tmp_path, {"sshd_config": line + "\n"})) == []


def test_switching_off_gos_hybrid_key_exchange_is_a_finding(tmp_path):
    repo = config_repo(
        tmp_path,
        {
            "Dockerfile": "FROM scratch\nENV GODEBUG=tlsmlkem=0\n",
            "k8s/deploy.yaml": 'env:\n  - name: GODEBUG\n    value: "http2client=0,tlsmlkem=0"\n',
            ".env": "GODEBUG=tlsmlkem=0\n",
            "notes.md": "we set tlsmlkem=0 once\n",
        },
    )
    found = config_found(code.scan_config_files(repo))
    assert set(found) == {"Dockerfile#go-pq-off-1", "k8s/deploy.yaml#go-pq-off-1"}
    draft = found["Dockerfile#go-pq-off-1"]
    assert draft["crypto"] == {
        "function": "key_exchange",
        "algorithm": "ECDH",
        "key_size": None,
        "protocol": "TLS",
    }
    assert draft["evidence"] == (
        "repo/ops/Dockerfile:2: Go's hybrid ML-KEM key exchange is switched off (tlsmlkem=0)"
    )


def test_text_from_a_config_file_never_reaches_a_finding(tmp_path):
    hostile = "x25519`<img>\x1b[31m"
    repo = config_repo(
        tmp_path,
        {
            "nginx.conf": f"ssl_ecdh_curve {hostile}:[link](http://evil.example);\n",
            "sshd_config": "KexAlgorithms " + "a" * 500 + "\n",
        },
    )
    drafts = code.scan_config_files(repo)
    assert len(drafts) == 2
    for draft in drafts:
        assert draft["crypto"]["algorithm"] == "unknown" and draft["confidence"] == "low"
        assert draft["evidence"].endswith("pins key exchange to a list that could not be read")


def test_config_scan_skips_symlinks_huge_files_and_other_file_types(tmp_path):
    repo = config_repo(
        tmp_path,
        {
            "huge.conf": "ssl_ecdh_curve prime256v1;\n" + "#" * (code.MAX_CONFIG_FILE_BYTES + 1),
            "readme.txt": "ssl_ecdh_curve prime256v1;\n",
            ".git/config.conf": "ssl_ecdh_curve prime256v1;\n",
        },
    )
    outside = tmp_path / "outside.conf"
    outside.write_text("ssl_ecdh_curve prime256v1;\n")
    os.symlink(outside, Path(repo) / "link.conf")
    assert code.scan_config_files(repo) == []


def test_the_collector_reports_pinned_configuration(tmp_path, monkeypatch):
    repo = config_repo(tmp_path, {"nginx.conf": "ssl_ecdh_curve prime256v1;\n"})
    monkeypatch.setattr(
        code, "run_semgrep", lambda target: {"results": [], "paths": {"scanned": []}}
    )
    drafts = list(code.CodeCollector().collect([repo], lab_engagement([repo])))
    assert [d["asset"]["location"] for d in drafts] == ["repo/ops/nginx.conf#tls-groups-1"]


# --- Review fixes -----------------------------------------------------------

SPELLINGS_PY = """import hashlib
from Crypto.Cipher import DES, DES3, ARC4
from Crypto.Hash import MD5, SHA1, SHA256
from cryptography.hazmat.primitives.ciphers.algorithms import TripleDES

def f(b, k):
    hashlib.new("MD5", b)
    hashlib.new(name="sha1")
    hashlib.new("sha256")
    MD5.new(b)
    SHA1.new(b)
    SHA256.new(b)
    DES.new(k, DES.MODE_ECB)
    DES3.new(k, DES3.MODE_CBC)
    TripleDES(k)
    ARC4.new(k)
"""
SPELLINGS_JS = """const crypto = require("crypto");
crypto.createHash("MD5");
crypto.createHash("SHA1");
crypto.createHash("sha256");
crypto.createHmac("sha1", key);
crypto.createCipheriv("des-cbc", key, iv);
crypto.createCipheriv("des-ede-cbc", key, iv);
crypto.createCipher("aes-192-cbc", pw);
crypto.createCipheriv("aes-256-gcm", key, iv);
crypto.createCipheriv("AES-128-GCM", key, iv);
"""
CURVES_GO = """package main

import "crypto/tls"

func main() {
	_ = &tls.Config{CurvePreferences: nil}
	_ = &tls.Config{CurvePreferences: []tls.CurveID{}}
	_ = &tls.Config{CurvePreferences: curves}
	_ = &tls.Config{CurvePreferences: []tls.CurveID{tls.SecP256r1MLKEM768}}
	_ = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.X25519MLKEM768}}
	_ = &tls.Config{MinVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.X25519}}
	cfg := &tls.Config{}
	cfg.CurvePreferences = []tls.CurveID{tls.CurveP256}
	cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256}
}
"""


@pytest.mark.semgrep
def test_rules_catch_common_spellings_and_leave_defaults_and_hybrid_lists_alone(tmp_path):
    repo = tmp_path / "svc"
    repo.mkdir()
    (repo / "a.py").write_text(SPELLINGS_PY)
    (repo / "b.js").write_text(SPELLINGS_JS)
    (repo / "c.go").write_text(CURVES_GO)
    drafts = code.parse_semgrep(code.run_semgrep(str(repo)), str(repo))
    found = {
        d["asset"]["location"].removeprefix("repo/svc/"): (
            d["crypto"]["algorithm"],
            d["crypto"]["key_size"],
            int(d["evidence"].split(":")[1]),
        )
        for d in drafts
    }
    assert found == {
        "a.py#md5-hash-1": ("MD5", None, 7),
        "a.py#md5-hash-2": ("MD5", None, 10),
        "a.py#sha1-hash-1": ("SHA-1", None, 8),
        "a.py#sha1-hash-2": ("SHA-1", None, 11),
        "a.py#des-cipher-1": ("DES", 56, 13),
        "a.py#3des-cipher-1": ("3DES", 168, 14),
        "a.py#3des-cipher-2": ("3DES", 168, 15),
        "a.py#rc4-cipher-1": ("RC4", None, 16),
        "b.js#md5-hash-1": ("MD5", None, 2),
        "b.js#sha1-hash-1": ("SHA-1", None, 3),
        "b.js#des-cipher-1": ("DES", 56, 6),
        "b.js#3des-cipher-1": ("3DES", 168, 7),
        "b.js#aes-192-cipher-1": ("AES", 192, 8),
        "b.js#aes-128-cipher-1": ("AES", 128, 10),
        "c.go#tls-groups-pinned-1": ("ECDH", None, 11),
        "c.go#tls-groups-pinned-2": ("ECDH", None, 13),
    }


def test_a_long_run_of_blanks_after_a_directive_does_not_stall_the_scan(tmp_path):
    import time

    repo = config_repo(
        tmp_path,
        {"nginx.conf": "ssl_ecdh_curve" + " " * 300_000 + "\nssl_ecdh_curve   prime256v1 ;\n"},
    )
    started = time.monotonic()
    (draft,) = code.scan_config_files(repo)
    assert time.monotonic() - started < 5
    assert draft["crypto"]["algorithm"] == "prime256v1"


@pytest.mark.parametrize(
    "name,text,algorithm",
    [
        ("sshd_config", "KexAlgorithms diffie-hellman-group1-sha1,mlkem768x25519-sha256", "DH"),
        (
            "sshd_config",
            "KexAlgorithms mlkem768x25519-sha256,diffie-hellman-group1-sha1",
            "X25519MLKEM768",
        ),
        ("nginx.conf", "ssl_ecdh_curve prime256v1:X25519MLKEM768;", "prime256v1"),
        ("nginx.conf", "ssl_ecdh_curve X25519:X25519Kyber768Draft00;", "X25519"),
    ],
)
def test_the_first_entry_of_a_pinned_list_decides(tmp_path, name, text, algorithm):
    (draft,) = code.scan_config_files(config_repo(tmp_path, {name: text + "\n"}))
    assert draft["crypto"]["algorithm"] == algorithm
    assert draft["evidence"].endswith(", ".join(re.split("[:,]", text.split()[-1].rstrip(";"))))


def test_environment_and_secret_files_are_never_opened(tmp_path, monkeypatch):
    names = [
        ".env",
        ".env.yaml",
        ".env.sh",
        "env.yaml",
        "prod.env.conf",
        "secrets.yaml",
        "k8s/app-secret.yml",
        "Secrets.toml",
    ]
    repo = config_repo(tmp_path, {name: "GODEBUG=tlsmlkem=0\n" for name in names})
    opened = []
    original = Path.read_text

    def recording(self, *args, **kwargs):
        opened.append(self.name)
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", recording)
    assert code.scan_config_files(repo) == []
    assert opened == []


def test_a_directive_is_read_only_from_the_kind_of_file_it_belongs_to(tmp_path):
    repo = config_repo(
        tmp_path,
        {
            "deploy.sh": "KEXALGORITHMS=hunter2_secret\nssl_ecdh_curve hunter2;\n",
            "values.yaml": "KexAlgorithms: hunter2_secret\n",
            "sshd_config.d/10-kex.conf": "KexAlgorithms curve25519-sha256\n",
        },
    )
    drafts = code.scan_config_files(repo)
    assert [d["asset"]["location"] for d in drafts] == [
        "repo/ops/sshd_config.d/10-kex.conf#ssh-kex-1"
    ]
    assert "hunter2" not in str(drafts)


def test_a_finding_in_a_configuration_file_is_a_configuration_change(tmp_path):
    repo = config_repo(
        tmp_path,
        {"nginx.conf": "ssl_ecdh_curve prime256v1;\n", "Dockerfile": "ENV GODEBUG=tlsmlkem=0\n"},
    )
    for draft in code.scan_config_files(repo):
        assert draft["enrichment"] == {
            "changeability": "configuration",
            "sources": ["changeability: a configuration file"],
        }
