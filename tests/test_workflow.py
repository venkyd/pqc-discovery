"""The CI workflow's safety properties, checked from its text. A pull request
from a fork runs the `test` and `drift` jobs with that fork's code, so those
jobs must hold nothing worth taking."""

import re
from pathlib import Path

import pytest
import yaml

PATH = Path(".github/workflows/discover.yml")
PULL_REQUEST_JOBS = ("test", "drift")


@pytest.fixture(scope="module")
def workflow():
    return yaml.safe_load(PATH.read_text())


def triggers(workflow):
    # YAML reads the bare key `on` as the boolean true.
    return workflow.get("on", workflow.get(True))


def steps(job):
    return job["steps"]


def test_it_runs_on_pull_requests_nightly_and_on_demand(workflow):
    assert set(triggers(workflow)) == {"pull_request", "schedule", "workflow_dispatch"}
    assert "pull_request_target" not in PATH.read_text()


def test_the_default_permission_is_read_only(workflow):
    assert workflow["permissions"] == {"contents": "read"}


def test_the_jobs_are_the_three_expected(workflow):
    assert set(workflow["jobs"]) == {"test", "drift", "nightly"}


@pytest.mark.parametrize("name", PULL_REQUEST_JOBS)
def test_pull_request_jobs_hold_no_secret_and_no_write_permission(workflow, name):
    job = workflow["jobs"][name]
    assert "permissions" not in job
    assert job["if"] == "github.event_name == 'pull_request'"
    text = yaml.safe_dump(job)
    assert "secrets." not in text and "github.token" not in text and "GH_TOKEN" not in text
    for step in steps(job):
        if "actions/checkout" in step.get("uses", ""):
            assert step["with"]["persist-credentials"] is False


def test_only_the_nightly_job_can_write_issues_and_never_on_a_pull_request(workflow):
    nightly = workflow["jobs"]["nightly"]
    assert nightly["permissions"] == {"contents": "read", "issues": "write"}
    assert nightly["if"] == "github.event_name != 'pull_request'"


def test_every_action_is_pinned_to_a_commit(workflow):
    used = [s["uses"] for job in workflow["jobs"].values() for s in steps(job) if "uses" in s]
    assert used
    for reference in used:
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", reference), reference


def test_no_expression_is_expanded_inside_a_script(workflow):
    for job in workflow["jobs"].values():
        for step in steps(job):
            assert "${{" not in step.get("run", ""), step.get("name")


def test_every_job_has_a_time_limit(workflow):
    for job in workflow["jobs"].values():
        assert 0 < job["timeout-minutes"] <= 45


def test_the_drift_job_runs_the_deterministic_check(workflow):
    scripts = [s.get("run", "") for s in steps(workflow["jobs"]["drift"])]
    joined = "\n".join(scripts)
    assert "pqc run engagements/lab/engagement.yaml --only code --no-model" in joined
    assert "pqc drift engagements/lab/engagement.yaml" in joined
    assert "lab/up.sh" not in joined


def test_the_nightly_job_labels_its_issue_and_stops_the_lab(workflow):
    job = workflow["jobs"]["nightly"]
    joined = "\n".join(s.get("run", "") for s in steps(job))
    assert "--label needs-review" in joined
    assert "--assignee" not in joined and "issue close" not in joined
    assert "--fail-on any" in joined
    last = steps(job)[-1]
    assert "lab/down.sh" in last["run"] and last["if"] == "always()"
