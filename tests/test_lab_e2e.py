"""End to end against the running lab. Run with: uv run pytest -m lab"""
from pathlib import Path

import pytest

import pqc.collectors  # noqa: F401
from pqc.engagement import load_engagement
from pqc.engine import run
from pqc.evaluate import evaluate, load_ground_truth
from pqc.policy import load_policy

pytestmark = pytest.mark.lab


def test_lab_run_finds_every_seed_with_no_extras():
    engagement = load_engagement(Path("engagements/lab/engagement.yaml"))
    result = run(engagement, load_policy(engagement.policy_profile))
    assert result.ok, [s for s in result.surfaces if s.status != "ok"]
    scored = evaluate(result.findings, load_ground_truth(Path("evals/ground_truth.yaml")))
    assert scored.missed == []
    assert scored.unexpected == []
    assert scored.recall == 1.0
    assert all(f.evidence and f.confidence and f.crypto.policy_rule for f in result.findings)


def test_two_lab_runs_give_the_same_ids():
    engagement = load_engagement(Path("engagements/lab/engagement.yaml"))
    policy = load_policy(engagement.policy_profile)
    first = [f.id for f in run(engagement, policy).findings]
    second = [f.id for f in run(engagement, policy).findings]
    assert first == second
