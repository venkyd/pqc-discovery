import json

import pytest
import yaml

from pqc.cli import main
from pqc.collectors import base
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


def test_run_writes_outputs_next_to_the_engagement(tmp_path, fake, capsys):
    fake()
    path = write_engagement(tmp_path)
    assert main(["run", str(path)]) == 0
    findings = json.loads((tmp_path / "out" / "findings.json").read_text())
    assert len(findings) == 2
    assert "2 findings" in capsys.readouterr().out
    cbom = json.loads((tmp_path / "out" / "cbom.json").read_text())
    assert cbom["bomFormat"] == "CycloneDX"
    assert len(cbom["components"]) == 2


def test_run_exits_1_when_a_target_fails_but_still_writes(tmp_path, fake, capsys):
    fake(fail_on="a:1")
    path = write_engagement(tmp_path)
    assert main(["run", str(path)]) == 1
    assert (tmp_path / "out" / "findings.json").is_file()
    assert "connection refused" in capsys.readouterr().out


@pytest.mark.parametrize(
    "overrides,message",
    [
        ({"collectors": ["nope"]}, "unknown collector"),
        ({"policy_profile": "absent"}, "policy profile"),
        ({"tier": "huge"}, "tier"),
    ],
)
def test_configuration_errors_exit_2_before_collecting(tmp_path, fake, capsys, overrides, message):
    fake()
    path = write_engagement(tmp_path, **overrides)
    assert main(["run", str(path)]) == 2
    assert message in capsys.readouterr().err
    assert not (tmp_path / "out").exists()


def test_missing_engagement_file_exits_2(tmp_path, capsys):
    assert main(["run", str(tmp_path / "absent.yaml")]) == 2
    assert "not found" in capsys.readouterr().err


def test_eval_reports_and_passes(tmp_path, fake, capsys):
    fake()
    path = write_engagement(tmp_path)
    assert main(["run", str(path)]) == 0
    truth = tmp_path / "truth.yaml"
    truth.write_text(
        yaml.safe_dump(
            {
                "items": [
                    {"id": "gt-a", "collector": "fake", "location": "tls/a:1/cert/0",
                     "algorithm": "RSA", "key_size": 2048, "quantum_risk": "signature"},
                    {"id": "gt-b", "collector": "fake", "location": "tls/b:2/cert/0",
                     "algorithm": "RSA"},
                ]
            }
        )
    )
    capsys.readouterr()
    assert main(["eval", str(path), "--ground-truth", str(truth)]) == 0
    out = capsys.readouterr().out
    assert "fake" in out
    assert "100%" in out


def test_eval_fails_below_threshold_and_names_what_was_missed(tmp_path, fake, capsys):
    fake()
    path = write_engagement(tmp_path)
    assert main(["run", str(path)]) == 0
    truth = tmp_path / "truth.yaml"
    truth.write_text(
        yaml.safe_dump(
            {
                "items": [
                    {"id": "gt-a", "collector": "fake", "location": "tls/a:1/cert/0",
                     "algorithm": "RSA"},
                    {"id": "gt-missing", "collector": "fake", "location": "tls/zzz/cert/0",
                     "algorithm": "RSA"},
                ]
            }
        )
    )
    capsys.readouterr()
    assert main(["eval", str(path), "--ground-truth", str(truth)]) == 1
    assert "gt-missing" in capsys.readouterr().out


def test_eval_without_a_prior_run_exits_2(tmp_path, capsys):
    path = write_engagement(tmp_path)
    assert main(["eval", str(path), "--ground-truth", "evals/ground_truth.yaml"]) == 2
    assert "pqc run" in capsys.readouterr().err


def test_eval_with_missing_ground_truth_exits_2(tmp_path, fake, capsys):
    fake()
    path = write_engagement(tmp_path)
    assert main(["run", str(path)]) == 0
    assert main(["eval", str(path), "--ground-truth", str(tmp_path / "absent.yaml")]) == 2


def test_only_with_an_unknown_name_exits_2_and_leaves_previous_outputs(tmp_path, fake, capsys):
    fake()
    path = write_engagement(tmp_path)
    assert main(["run", str(path)]) == 0
    before = (tmp_path / "out" / "findings.json").read_text()
    capsys.readouterr()
    assert main(["run", str(path), "--only", "tsl"]) == 2
    assert "tsl" in capsys.readouterr().err
    assert (tmp_path / "out" / "findings.json").read_text() == before


def test_surface_notes_are_printed(tmp_path, capsys):
    import logging

    def make(target):
        logging.getLogger("pqc.collector").warning("2 source files not scanned")
        return []

    base.register(Fake(make=make))
    try:
        main(["run", str(write_engagement(tmp_path))])
    finally:
        base.unregister("fake")
    assert "note: 2 source files not scanned" in capsys.readouterr().out


def test_run_writes_a_graph_and_graph_lists_queries(tmp_path, fake, capsys):
    fake()
    path = write_engagement(tmp_path)
    assert main(["run", str(path)]) == 0
    assert (tmp_path / "out" / "graph.db").is_file()
    capsys.readouterr()
    assert main(["graph", str(path)]) == 0
    out = capsys.readouterr().out
    for name in ["internet-classical-kex", "long-lived-classical-certs", "depends-on", "owners-by-risk"]:
        assert name in out


def test_graph_runs_a_query(tmp_path, fake, capsys):
    fake()
    path = write_engagement(tmp_path, exposure={"tls": "internet"})
    assert main(["run", str(path)]) == 0
    capsys.readouterr()
    assert main(["graph", str(path), "owners-by-risk"]) == 0
    out = capsys.readouterr().out
    assert "owner\tfindings_at_risk" in out
    assert "unknown\t2" in out
    assert main(["graph", str(path), "internet-classical-kex"]) == 0
    assert "(no rows)" in capsys.readouterr().out


@pytest.mark.parametrize(
    "args,message",
    [
        (["nope"], "unknown query"),
        (["depends-on"], "--asset"),
    ],
)
def test_graph_errors_exit_2(tmp_path, fake, capsys, args, message):
    fake()
    path = write_engagement(tmp_path)
    assert main(["run", str(path)]) == 0
    capsys.readouterr()
    assert main(["graph", str(path), *args]) == 2
    assert message in capsys.readouterr().err


def test_graph_without_a_prior_run_exits_2(tmp_path, capsys):
    assert main(["graph", str(write_engagement(tmp_path)), "owners-by-risk"]) == 2
    assert "pqc run" in capsys.readouterr().err
