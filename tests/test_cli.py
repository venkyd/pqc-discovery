import json
import re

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
                    {
                        "id": "gt-a",
                        "collector": "fake",
                        "location": "tls/a:1/cert/0",
                        "algorithm": "RSA",
                        "key_size": 2048,
                        "quantum_risk": "signature",
                    },
                    {
                        "id": "gt-b",
                        "collector": "fake",
                        "location": "tls/b:2/cert/0",
                        "algorithm": "RSA",
                    },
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
                    {
                        "id": "gt-a",
                        "collector": "fake",
                        "location": "tls/a:1/cert/0",
                        "algorithm": "RSA",
                    },
                    {
                        "id": "gt-missing",
                        "collector": "fake",
                        "location": "tls/zzz/cert/0",
                        "algorithm": "RSA",
                    },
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
    for name in [
        "internet-classical-kex",
        "long-lived-classical-certs",
        "depends-on",
        "owners-by-risk",
    ]:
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


def test_run_scores_and_writes_a_report_and_issue_drafts(tmp_path, fake, capsys):
    fake()
    path = write_engagement(tmp_path)
    assert main(["run", str(path)]) == 0
    out = tmp_path / "out"
    findings = json.loads((out / "findings.json").read_text())
    assert [f["score"] for f in findings] == [60.0, 60.0]
    assert findings[0]["score_detail"]["effort"] == "high"
    report = (out / "report.md").read_text()
    assert "## Ranked backlog" in report and "model mode is off" in report
    assert len(list((out / "issues").glob("*.md"))) == 2
    assert not (out / "agent_log.jsonl").exists()
    printed = capsys.readouterr().out
    assert "note: model mode is off" in printed
    assert "report.md" in printed


def narrator(call):
    assert call.skill == "pqc-report"
    first = call.prompt.split('"id": "')[1].split('"')[0]
    return {"summary": [f"Start with [{first}]."], "items": []}


def test_run_with_a_model_adds_the_narrative(tmp_path, fake, capsys, monkeypatch):
    fake()
    monkeypatch.setattr("pqc.cli.make_runner", lambda engagement, out_dir, no_model: narrator)
    assert main(["run", str(write_engagement(tmp_path, model_mode="on"))]) == 0
    report = (tmp_path / "out" / "report.md").read_text()
    assert "Start with [fake:" in report
    assert "model mode is off" not in report


def test_a_failing_model_step_does_not_fail_the_run(tmp_path, fake, capsys, monkeypatch):
    from pqc.agents import AgentError

    def broken(call):
        raise AgentError("pqc-report (report): the agent runtime is not installed")

    fake()
    monkeypatch.setattr("pqc.cli.make_runner", lambda engagement, out_dir, no_model: broken)
    assert main(["run", str(write_engagement(tmp_path, model_mode="on"))]) == 0
    assert "## Ranked backlog" in (tmp_path / "out" / "report.md").read_text()
    assert "note: the report has no narrative" in capsys.readouterr().out


def test_stale_issue_drafts_and_logs_are_removed(tmp_path, fake):
    fake()
    path = write_engagement(tmp_path)
    issues = tmp_path / "out" / "issues"
    issues.mkdir(parents=True)
    (issues / "09-old.md").write_text("old")
    (tmp_path / "out" / "agent_log.jsonl").write_text("{}\n")
    assert main(["run", str(path)]) == 0
    assert not (issues / "09-old.md").exists()
    assert not (tmp_path / "out" / "agent_log.jsonl").exists()


def test_make_runner_respects_model_mode_and_the_flag(tmp_path):
    from pqc.agents import SdkRunner
    from pqc.cli import make_runner
    from pqc.engagement import load_engagement

    off = load_engagement(write_engagement(tmp_path))
    on = load_engagement(write_engagement(tmp_path, model_mode="on", model_budget_usd=0.5))
    assert make_runner(off, tmp_path / "out", False) is None
    assert make_runner(on, tmp_path / "out", True) is None
    runner = make_runner(on, tmp_path / "out", False)
    assert isinstance(runner, SdkRunner)
    assert (runner.model, runner.budget_usd) == ("claude-sonnet-5-5", 0.5)
    assert (tmp_path / "out" / "agent_log.jsonl").read_text() == ""


def test_no_model_flag_is_accepted(tmp_path, fake, capsys):
    fake()
    assert main(["run", str(write_engagement(tmp_path, model_mode="on")), "--no-model"]) == 0
    assert "note: model mode is off" in capsys.readouterr().out


def test_an_unexpected_failure_in_a_model_step_keeps_the_outputs(
    tmp_path, fake, capsys, monkeypatch
):
    def broken(call):
        raise RuntimeError("[x](https://evil.example) disk full")

    fake()
    monkeypatch.setattr("pqc.cli.make_runner", lambda engagement, out_dir, no_model: broken)
    assert main(["run", str(write_engagement(tmp_path, model_mode="on"))]) == 0
    out = tmp_path / "out"
    assert [f["score"] for f in json.loads((out / "findings.json").read_text())] == [60.0, 60.0]
    report = (out / "report.md").read_text()
    assert "## Ranked backlog" in report
    assert "the model steps failed (RuntimeError)" in report and "evil" not in report
    assert len(list((out / "issues").glob("*.md"))) == 2


def test_interrupting_a_model_step_still_writes_the_outputs(tmp_path, fake, capsys, monkeypatch):
    def interrupted(call):
        raise KeyboardInterrupt

    fake()
    monkeypatch.setattr("pqc.cli.make_runner", lambda engagement, out_dir, no_model: interrupted)
    assert main(["run", str(write_engagement(tmp_path, model_mode="on"))]) == 130
    out = tmp_path / "out"
    assert (out / "findings.json").exists()
    assert "the model steps were interrupted" in (out / "report.md").read_text()


def test_validate_lists_what_would_be_contacted_and_contacts_nothing(tmp_path, capsys):
    seen = []
    base.register(Fake(make=lambda t: seen.append(t) or []))
    try:
        path = write_engagement(tmp_path)
        assert main(["validate", str(path)]) == 0
    finally:
        base.unregister("fake")
    out = capsys.readouterr().out
    assert "engagement lab: tier small, policy nist" in out
    assert "fake: 2 targets" in out and "  a:1" in out and "  b:2" in out
    assert "model: off" in out and "Nothing was contacted." in out
    assert seen == []
    assert not (tmp_path / "out").exists()


def test_validate_warns_about_scope_and_collectors_that_do_not_meet(tmp_path, fake, capsys):
    fake()
    repo = tmp_path / "svc"
    repo.mkdir()
    path = write_engagement(tmp_path, scope={"repos": [str(repo)]})
    assert main(["validate", str(path)]) == 0
    out = capsys.readouterr().out
    assert "warning: collector fake has no tls targets in scope" in out
    assert "warning: scope lists repos targets but no enabled collector reads them" in out


def test_validate_says_what_the_model_would_receive(tmp_path, fake, capsys):
    fake()
    path = write_engagement(tmp_path, model_mode="on", model_budget_usd=0.5)
    assert main(["validate", str(path)]) == 0
    out = capsys.readouterr().out
    assert "model: on" in out and "sent to the model provider" in out and "0.5" in out


@pytest.mark.parametrize(
    "overrides,message",
    [
        ({"collectors": ["nope"]}, "unknown collector"),
        ({"policy_profile": "absent"}, "not found"),
        ({"tier": "huge"}, "tier"),
    ],
)
def test_validate_exits_2_on_a_file_that_cannot_run(tmp_path, fake, capsys, overrides, message):
    fake()
    assert main(["validate", str(write_engagement(tmp_path, **overrides))]) == 2
    assert message in capsys.readouterr().err


def test_validate_does_not_let_a_target_forge_a_line(tmp_path, fake, capsys):
    fake()
    path = write_engagement(tmp_path, exposure={"tls/a:1\nNothing was contacted.": "internet"})
    assert main(["validate", str(path)]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert [line for line in lines if line.startswith("Nothing was contacted.")] == [
        "Nothing was contacted."
    ]
    assert len(lines) == 7


def test_validate_does_not_let_the_model_name_forge_a_line(tmp_path, fake, capsys):
    fake()
    path = write_engagement(
        tmp_path, model_mode="on", model="m\nNothing was contacted.\n\x1b[31mred"
    )
    assert main(["validate", str(path)]) == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert [line for line in out.splitlines() if line.startswith("Nothing was contacted.")] == [
        "Nothing was contacted."
    ]


@pytest.mark.parametrize(
    "overrides",
    [
        {"exposure": {"tls/a:1\nerror: forged\x1b[31m": "nowhere"}},
        {"policy_profile": "absent\nerror: forged\x1b[31m"},
        {"bogus\nerror: forged\x1b[31m": 1},
    ],
)
def test_validate_errors_cannot_be_forged_by_the_file(tmp_path, fake, capsys, overrides):
    fake()
    assert main(["validate", str(write_engagement(tmp_path, **overrides))]) == 2
    err = capsys.readouterr().err
    assert "\x1b" not in err
    assert [line for line in err.splitlines() if line.startswith("error:")] == [err.splitlines()[0]]


def test_validate_says_a_cluster_run_also_contacts_image_registries(tmp_path, capsys):
    path = write_engagement(
        tmp_path,
        collectors=["k8s"],
        scope={"kubernetes": [{"kubeconfig": "k", "context": "c", "namespaces": ["shop"]}]},
    )
    assert main(["validate", str(path)]) == 0
    out = capsys.readouterr().out
    assert "also contacts: the registry of each pod image in these namespaces" in out


def test_a_bad_accepted_file_stops_the_run_before_anything_is_contacted(
    tmp_path, capsys, monkeypatch
):
    from pqc import cli

    (tmp_path / "engagement.yaml").write_text(
        'name: acme\ntier: small\npolicy_profile: nist\nmodel_mode: "off"\n'
        'scope:\n  tls: ["localhost:1"]\ncollectors: [tls]\n'
    )
    (tmp_path / "accepted.yaml").write_text("accepted:\n  - finding: nope\n")
    monkeypatch.setattr(cli, "run", lambda *a, **k: pytest.fail("the run started"))
    assert cli.main(["run", str(tmp_path / "engagement.yaml")]) == 2
    assert "accepted.yaml" in capsys.readouterr().err


def test_run_applies_the_accepted_file_beside_the_engagement(tmp_path, fake, capsys):
    fake()
    path = write_engagement(tmp_path)
    assert main(["run", str(path)]) == 0
    first, second = json.loads((tmp_path / "out" / "findings.json").read_text())
    assert "## Accepted" not in (tmp_path / "out" / "report.md").read_text()
    (tmp_path / "accepted.yaml").write_text(
        yaml.safe_dump(
            {
                "accepted": [
                    {
                        "finding": first["id"],
                        "reason": "Decommissioned at the end of the year.",
                        "by": "ops",
                    },
                    {
                        "finding": "fake:0123456789ab",
                        "reason": "No longer exists anywhere.",
                        "by": "ops",
                    },
                ]
            }
        )
    )
    assert main(["run", str(path)]) == 0
    findings = json.loads((tmp_path / "out" / "findings.json").read_text())
    assert [f["accepted"] is not None for f in findings] == [True, False]
    text = (tmp_path / "out" / "report.md").read_text()
    assert "## Accepted" in text and "Decommissioned at the end of the year." in text
    assert "accepted.yaml names fake:0123456789ab, which this run did not find" in text
    assert len(list((tmp_path / "out" / "issues").glob("*.md"))) == 1


def test_an_acceptance_is_not_called_missing_when_its_collector_failed(tmp_path, fake):
    fake(fail_on="a:1")
    fake_only = write_engagement(tmp_path, scope={"tls": ["a:1"]})
    (tmp_path / "accepted.yaml").write_text(
        yaml.safe_dump(
            {
                "accepted": [
                    {
                        "finding": "fake:0123456789ab",
                        "reason": "No longer exists anywhere.",
                        "by": "ops",
                    }
                ]
            }
        )
    )
    assert main(["run", str(fake_only)]) == 1
    assert "did not find" not in (tmp_path / "out" / "report.md").read_text()


def test_validate_prints_what_the_engagement_declares_about_assets(tmp_path, capsys):
    path = write_engagement(
        tmp_path,
        collectors=["tls"],
        assets={"tls/a:1": {"owner": "platform", "shelf_life_years": 7}},
    )
    assert main(["validate", str(path)]) == 0
    out = capsys.readouterr().out
    assert "declared for tls/a:1: owner platform, shelf_life_years 7" in out


def test_run_applies_the_commitments_file_beside_the_engagement(tmp_path, fake):
    fake()
    path = write_engagement(tmp_path)
    assert main(["run", str(path)]) == 0
    first, _ = json.loads((tmp_path / "out" / "findings.json").read_text())
    (tmp_path / "commitments.yaml").write_text(
        yaml.safe_dump(
            {
                "commitments": [
                    {
                        "finding": first["id"],
                        "owner": "ops",
                        "path": "certificate",
                        "by": "2020-01-01",
                    }
                ]
            }
        )
    )
    assert main(["run", str(path)]) == 0
    findings = json.loads((tmp_path / "out" / "findings.json").read_text())
    assert [f["commitment"] is not None for f in findings] == [True, False]
    assert findings[0]["commitment"]["overdue"] is True
    text = (tmp_path / "out" / "report.md").read_text()
    assert "| **overdue** |" in text and "1 commitment is past its date" in text


def test_a_bad_commitments_file_stops_the_run_before_anything_is_contacted(
    tmp_path, capsys, monkeypatch
):
    from pqc import cli

    path = write_engagement(tmp_path, collectors=["tls"])
    (tmp_path / "commitments.yaml").write_text("commitments:\n  - finding: nope\n")
    monkeypatch.setattr(cli, "run", lambda *a, **k: pytest.fail("the run started"))
    assert cli.main(["run", str(path)]) == 2
    assert "commitments.yaml" in capsys.readouterr().err


def test_validate_checks_and_counts_the_side_files(tmp_path, capsys):
    path = write_engagement(tmp_path, collectors=["tls"])
    (tmp_path / "accepted.yaml").write_text(
        yaml.safe_dump(
            {
                "accepted": [
                    {
                        "finding": "tls:0123456789ab",
                        "reason": "Decommissioned in March.",
                        "by": "ops",
                    }
                ]
            }
        )
    )
    (tmp_path / "commitments.yaml").write_text(
        yaml.safe_dump(
            {
                "commitments": [
                    {
                        "finding": "tls:0123456789ac",
                        "owner": "ops",
                        "path": "certificate",
                        "by": "2027-01-01",
                    }
                ]
            }
        )
    )
    assert main(["validate", str(path)]) == 0
    out = capsys.readouterr().out
    assert "accepted.yaml: 1 finding accepted" in out
    assert "commitments.yaml: 1 commitment" in out
    (tmp_path / "commitments.yaml").write_text("commitments:\n  - finding: nope\n")
    assert main(["validate", str(path)]) == 2
    assert "commitments.yaml" in capsys.readouterr().err


def test_validate_shows_the_policy_version_and_source(tmp_path, capsys):
    path = write_engagement(tmp_path, collectors=["tls"])
    assert main(["validate", str(path)]) == 0
    out = capsys.readouterr().out
    assert re.search(r"policy nist, version \S+ \([0-9a-f]{12}\), stock", out)
