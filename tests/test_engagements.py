"""Every engagement committed to the repo is usable as it stands."""

from pathlib import Path

import pytest

import pqc.collectors  # noqa: F401
from pqc.collectors.base import get
from pqc.drift import entries, load_cbom
from pqc.engagement import load_engagement
from pqc.policy import load_policy

PATHS = sorted(Path("engagements").glob("*/engagement.yaml"))


def test_there_are_two_engagements_of_different_shape():
    by_name = {load_engagement(p).name: load_engagement(p) for p in PATHS}
    assert set(by_name) == {"lab", "lab-perimeter"}
    lab, perimeter = by_name["lab"], by_name["lab-perimeter"]
    assert (perimeter.tier, perimeter.model_mode) == ("medium", "off")
    assert perimeter.collectors == ["tls", "ldap"]
    assert perimeter.scope.repos == [] and perimeter.scope.kubernetes == []
    assert set(perimeter.collectors) < set(lab.collectors)
    assert perimeter.exposure != lab.exposure


@pytest.mark.parametrize("path", PATHS, ids=lambda p: p.parent.name)
def test_an_engagement_loads_with_its_policy_collectors_and_baseline(path):
    engagement = load_engagement(path)
    assert engagement.name == path.parent.name
    assert load_policy(engagement.policy_profile).scoring is not None
    for name in engagement.collectors:
        assert engagement.targets(get(name).scope_kind), name
    baseline = entries(load_cbom(path.parent / "baseline" / "cbom.json"))
    assert baseline
    assert {entry.collector for entry in baseline} <= set(engagement.collectors)
