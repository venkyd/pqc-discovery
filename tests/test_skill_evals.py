"""Skill evals on the seeded hard cases. These call a real model:
    uv run pytest -m model
They need the Claude Agent SDK and a logged-in `claude`; they do not need the lab."""
import json
from pathlib import Path

import pytest

import pqc.collectors  # noqa: F401
from pqc.agents import AgentLog, SdkRunner
from pqc.engagement import load_engagement
from pqc.engine import run
from pqc.finding import Finding
from pqc.policy import load_policy
from pqc.triage import triage
from tests.helpers import finding_dict

pytestmark = pytest.mark.model
WRAPPED = "repo/payments/vault.py#dynamic-crypto-import-1"


@pytest.fixture(scope="module")
def lab():
    engagement = load_engagement(Path("engagements/lab/engagement.yaml"))
    policy = load_policy(engagement.policy_profile)
    findings = run(engagement, policy, only=["code"]).findings
    # One finding per repo, so every repo is enriched whether or not the lab is up.
    for repo in ("payments", "auth", "legacy", "directory-client"):
        findings.append(Finding.model_validate(finding_dict(
            collector="code", location=f"repo/{repo}/eval-marker#seed-1",
            function="key_generation", quantum_risk="hndl",
            policy_rule="nist/classical-key-establishment", asset_type="source_code",
        )))
    return engagement, policy, findings


@pytest.fixture(scope="module")
def session(tmp_path_factory):
    path = tmp_path_factory.mktemp("agents") / "agent_log.jsonl"
    return SdkRunner("claude-sonnet-5-5", 3.0, AgentLog(path)), path


@pytest.fixture(scope="module")
def triaged(lab, session):
    engagement, policy, findings = lab
    return triage(findings, engagement, policy, session[0])


def in_repo(findings, repo):
    return next(f for f in findings if f.asset.location.startswith(f"repo/{repo}/"))


def test_triage_finds_the_wrapped_call(triaged, session):
    findings, notes = triaged
    print(session[1].read_text())
    assert notes == []
    finding = next(f for f in findings if f.asset.location == WRAPPED)
    assert finding.triage.verdict == "true_positive"
    assert (finding.crypto.algorithm, finding.crypto.key_size) == ("ECDSA", 256)
    assert finding.crypto.quantum_risk == "hndl"
