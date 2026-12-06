import json

import pytest
import yaml

from pqc.cli import main
from pqc.collectors import base
from tests.helpers import make_cert_pem
from tests.test_engine import Fake


def write_engagement(tmp_path, **overrides):
    data = {
        "name": "lab",
        "tier": "small",
        "policy_profile": "nist",
        "model_mode": "off",
        "scope": {"tls": ["a:1", "b:2"]},
        "collectors": ["fake"],
    }
    data.update(overrides)
    path = tmp_path / "engagement.yaml"
    path.write_text(yaml.safe_dump(data))
    return path


@pytest.fixture
def fake():
    def install(**kwargs):
        base.register(Fake(**kwargs))

    yield install
    base.unregister("fake")


def test_a_pull_request_adding_an_rsa_certificate_fails_the_check(tmp_path, capsys):
    repo = tmp_path / "service"
    repo.mkdir()
    (repo / "app.py").write_text("print('hello')\n")
    path = write_engagement(tmp_path, scope={"repos": [str(repo)]}, collectors=["code"])
    assert main(["run", str(path)]) == 0
    assert main(["drift", str(path), "--accept"]) == 0
    assert main(["drift", str(path)]) == 0

    (repo / "certs").mkdir()
    (repo / "certs" / "server.crt").write_text(make_cert_pem("rsa"))
    assert main(["run", str(path)]) == 0
    capsys.readouterr()
    report = tmp_path / "drift.md"
    assert main(["drift", str(path), "--report", str(report)]) == 1
    out = capsys.readouterr().out
    assert "new, at quantum risk (1):" in out
    assert "repo/service/certs/server.crt#cert-0" in out and "RSA-2048" in out
    assert "FAIL" in out and "--accept" in out
    assert "repo/service/certs/server.crt#cert-0" in report.read_text()

    assert main(["drift", str(path), "--accept"]) == 0
    assert main(["drift", str(path)]) == 0


def test_drift_without_a_run_exits_2(tmp_path, capsys):
    assert main(["drift", str(write_engagement(tmp_path))]) == 2
    assert "run `pqc run" in capsys.readouterr().err


def test_drift_without_a_baseline_exits_2_and_says_how_to_make_one(tmp_path, fake, capsys):
    fake()
    path = write_engagement(tmp_path)
    assert main(["run", str(path)]) == 0
    capsys.readouterr()
    assert main(["drift", str(path)]) == 2
    err = capsys.readouterr().err
    assert "no baseline at" in err and "--accept" in err


def test_accept_writes_the_baseline_next_to_the_engagement(tmp_path, fake, capsys):
    fake()
    path = write_engagement(tmp_path)
    assert main(["run", str(path)]) == 0
    assert main(["drift", str(path), "--accept"]) == 0
    baseline = json.loads((tmp_path / "baseline" / "cbom.json").read_text())
    assert len(baseline["components"]) == 2
    assert "baseline written to" in capsys.readouterr().out
    assert main(["drift", str(path)]) == 0
    assert "PASS" in capsys.readouterr().out


@pytest.mark.parametrize("content", ["{not json", '{"hello": "world"}', "[]"])
def test_a_baseline_that_cannot_be_read_exits_2(tmp_path, fake, capsys, content):
    fake()
    path = write_engagement(tmp_path)
    assert main(["run", str(path)]) == 0
    (tmp_path / "baseline").mkdir()
    (tmp_path / "baseline" / "cbom.json").write_text(content)
    capsys.readouterr()
    assert main(["drift", str(path)]) == 2
    assert "error:" in capsys.readouterr().err
    assert main(["drift", str(path), "--accept"]) == 2


def test_a_missing_engagement_file_exits_2(tmp_path, capsys):
    assert main(["drift", str(tmp_path / "absent.yaml")]) == 2
    assert "error:" in capsys.readouterr().err


def test_a_removed_finding_fails_only_when_asked(tmp_path, fake, capsys):
    fake()
    path = write_engagement(tmp_path)
    assert main(["run", str(path)]) == 0
    assert main(["drift", str(path), "--accept"]) == 0
    path = write_engagement(tmp_path, scope={"tls": ["a:1"]})
    assert main(["run", str(path)]) == 0
    capsys.readouterr()
    assert main(["drift", str(path)]) == 0
    out = capsys.readouterr().out
    assert "no longer found (1):" in out and "PASS" in out
    assert main(["drift", str(path), "--fail-on", "any"]) == 1
    assert "FAIL" in capsys.readouterr().out


def test_a_run_with_a_failed_surface_cannot_be_accepted(tmp_path, fake, capsys):
    fake(fail_on="b:2")
    path = write_engagement(tmp_path)
    assert main(["run", str(path)]) == 1
    capsys.readouterr()
    assert main(["drift", str(path), "--accept"]) == 2
    assert "did not examine every surface" in capsys.readouterr().err
    assert not (tmp_path / "baseline" / "cbom.json").exists()


def test_another_baseline_can_be_named(tmp_path, fake, capsys):
    fake()
    path = write_engagement(tmp_path)
    other = tmp_path / "elsewhere" / "base.json"
    assert main(["run", str(path)]) == 0
    assert main(["drift", str(path), "--accept", "--baseline", str(other)]) == 0
    assert other.is_file() and not (tmp_path / "baseline").exists()
    assert main(["drift", str(path), "--baseline", str(other)]) == 0


def test_accept_keeps_missing_findings_unless_pruning(tmp_path, fake, capsys):
    fake()
    path = write_engagement(tmp_path)
    assert main(["run", str(path)]) == 0
    assert main(["drift", str(path), "--accept"]) == 0
    path = write_engagement(tmp_path, scope={"tls": ["a:1"]})
    assert main(["run", str(path)]) == 0
    baseline = tmp_path / "baseline" / "cbom.json"
    assert main(["drift", str(path), "--accept"]) == 0
    assert len(json.loads(baseline.read_text())["components"]) == 2
    assert main(["drift", str(path), "--accept", "--prune"]) == 0
    assert len(json.loads(baseline.read_text())["components"]) == 1


def test_prune_needs_accept(tmp_path, fake, capsys):
    fake()
    path = write_engagement(tmp_path)
    assert main(["run", str(path)]) == 0
    assert main(["drift", str(path), "--accept"]) == 0
    capsys.readouterr()
    assert main(["drift", str(path), "--prune"]) == 2
    assert "--prune only applies with --accept" in capsys.readouterr().err
