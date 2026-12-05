import os
from pathlib import Path

import pytest

from pqc.collectors import code
from pqc.collectors.base import CollectorError
from pqc.engagement import Engagement, ScopeError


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
        "results": [
            result("repo/keys.py", 6, "rsa-keygen", {"$BITS": "2048"},
                   algorithm="RSA")
        ]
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
            result("repo/keys.py", 6, "rsa-keygen", {"$BITS": "settings.KEY_BITS"},
                   algorithm="RSA")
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
            result("repo/tokens.js", 4, "jwt-sign-alg", {"$ALG": alg},
                   function="signature", algorithm_from="jwt_alg")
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


def test_missing_semgrep_binary_raises(monkeypatch):
    monkeypatch.setattr(code.shutil, "which", lambda name: None)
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
            "name": "lab", "tier": "small", "policy_profile": "nist",
            "model_mode": "off", "scope": {"repos": repos}, "collectors": ["code"],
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
            d["crypto"]["algorithm"], d["crypto"]["key_size"], d["confidence"]
        )
        for d in drafts
    }
    assert found == {
        "repo/payments/keys.py#rsa-keygen-1": ("RSA", 2048, "high"),
        "repo/payments/vault.py#dynamic-crypto-import-1": ("unknown", None, "low"),
        "repo/auth/tokens.js#jwt-sign-alg-1": ("ECDSA", 256, "high"),
        "repo/auth/config.js#jwt-alg-constant-1": ("RSA", None, "medium"),
        "repo/legacy/main.go#rsa-keygen-1": ("RSA", 2048, "high"),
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
            result("repo/a.py", 3, "rsa-keygen",
                   {"$BITS": 'load("-----BEGIN RSA PRIVATE KEY-----")'}, algorithm="RSA")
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
