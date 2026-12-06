import json
from datetime import UTC, datetime

import pytest

from pqc.collectors import base
from pqc.engagement import Engagement
from pqc.engine import run, write_outputs
from pqc.policy import load_policy

NOW = datetime(2026, 12, 5, 10, 0, 0, tzinfo=UTC)


def draft(target, algorithm="RSA", function="signature", key_size=2048, **extra):
    record = {
        "asset": {
            "type": "tls_certificate",
            "name": target,
            "environment": "network",
            "location": f"tls/{target}/cert/0",
        },
        "crypto": {"function": function, "algorithm": algorithm, "key_size": key_size},
        "evidence": f"certificate presented by {target}",
        "confidence": "high",
    }
    record.update(extra)
    return record


class Fake:
    name = "fake"
    scope_kind = "tls"

    def __init__(self, make=None, fail_on=None):
        self.make = make or (lambda t: [draft(t)])
        self.fail_on = fail_on
        self.seen = []

    def collect(self, targets, engagement):
        for target in targets:
            self.seen.append(target)
            if target == self.fail_on:
                raise RuntimeError("connection refused")
            yield from self.make(target)


@pytest.fixture
def engagement():
    return Engagement.model_validate(
        {
            "name": "lab",
            "tier": "small",
            "policy_profile": "nist",
            "model_mode": "off",
            "scope": {"tls": ["a:1", "b:2"]},
            "collectors": ["fake"],
        }
    )


@pytest.fixture
def policy():
    return load_policy("nist")


@pytest.fixture
def fake():
    def install(**kwargs):
        collector = Fake(**kwargs)
        base.register(collector)
        return collector

    yield install
    base.unregister("fake")


def test_run_finalizes_drafts(engagement, policy, fake):
    fake()
    result = run(engagement, policy, now=NOW)
    assert result.ok
    assert result.run_id == "2026-12-05T10:00:00Z-lab"
    assert len(result.findings) == 2
    f = result.findings[0]
    assert f.collector == "fake"
    assert f.id.startswith("fake:")
    assert f.crypto.quantum_risk == "signature"
    assert f.crypto.policy_rule == "nist/classical-signature"
    assert f.run.collected_at == "2026-12-05T10:00:00Z"
    assert [s.status for s in result.surfaces] == ["ok", "ok"]


def test_findings_are_sorted_by_id_and_stable_across_runs(engagement, policy, fake):
    fake()
    first = run(engagement, policy, now=NOW)
    second = run(engagement, policy, now=datetime(2027, 1, 1, tzinfo=UTC))
    ids = [f.id for f in first.findings]
    assert ids == sorted(ids)
    assert ids == [f.id for f in second.findings]


def test_one_failing_target_does_not_stop_the_others(engagement, policy, fake):
    fake(fail_on="a:1")
    result = run(engagement, policy, now=NOW)
    assert not result.ok
    by_target = {s.target: s for s in result.surfaces}
    assert by_target["a:1"].status == "failed"
    assert "connection refused" in by_target["a:1"].error
    assert by_target["b:2"].status == "ok"
    assert [f.asset.name for f in result.findings] == ["b:2"]


def test_invalid_draft_is_dropped_and_the_rest_kept(engagement, policy, fake):
    def make(target):
        return [
            draft(target),
            draft(target, evidence=""),
            draft(target, private_key="secret"),
            {"asset": {}},
            "not a dict",
        ]

    fake(make=make)
    result = run(engagement, policy, now=NOW)
    assert len(result.findings) == 2
    assert all(s.dropped == 4 and s.findings == 1 for s in result.surfaces)
    assert result.ok


def test_duplicate_ids_are_dropped(engagement, policy, fake):
    fake(make=lambda t: [draft(t), draft(t)])
    result = run(engagement, policy, now=NOW)
    assert len(result.findings) == 2
    assert all(s.dropped == 1 for s in result.surfaces)


def test_only_runs_the_named_collector(engagement, policy, fake):
    collector = fake()
    result = run(engagement, policy, only=["fake"], now=NOW)
    assert collector.seen == ["a:1", "b:2"]
    assert len(result.findings) == 2


def test_only_with_a_name_the_engagement_does_not_list_is_an_error(engagement, policy, fake):
    collector = fake()
    with pytest.raises(base.UnknownCollector, match="tsl"):
        run(engagement, policy, only=["tsl"], now=NOW)
    assert collector.seen == []


def test_collector_warnings_are_recorded_on_the_surface(engagement, policy, fake, tmp_path):
    import logging

    def make(target):
        logging.getLogger("pqc.collector").warning("3 files not scanned on %s", target)
        return [draft(target)]

    fake(make=make)
    result = run(engagement, policy, now=NOW)
    assert [s.notes for s in result.surfaces] == [
        ["3 files not scanned on a:1"],
        ["3 files not scanned on b:2"],
    ]
    write_outputs(result, tmp_path)
    summary = json.loads((tmp_path / "run.json").read_text())
    assert summary["surfaces"][0]["notes"] == ["3 files not scanned on a:1"]


def test_collector_with_no_targets_is_reported(policy, fake):
    fake()
    eng = Engagement.model_validate(
        {
            "name": "lab",
            "tier": "small",
            "policy_profile": "nist",
            "model_mode": "off",
            "scope": {},
            "collectors": ["fake"],
        }
    )
    result = run(eng, policy, now=NOW)
    assert not result.ok
    assert "no targets" in result.surfaces[0].error


def test_unknown_collector_raises(engagement, policy):
    with pytest.raises(base.UnknownCollector, match="fake"):
        run(engagement, policy, now=NOW)


def test_write_outputs(engagement, policy, fake, tmp_path):
    fake(fail_on="a:1")
    result = run(engagement, policy, now=NOW)
    out = tmp_path / "out"
    write_outputs(result, out)
    findings = json.loads((out / "findings.json").read_text())
    summary = json.loads((out / "run.json").read_text())
    assert [f["id"] for f in findings] == [f.id for f in result.findings]
    assert summary["run_id"] == result.run_id
    assert summary["ok"] is False
    assert {s["target"]: s["status"] for s in summary["surfaces"]} == {
        "a:1": "failed",
        "b:2": "ok",
    }


def library_draft(target, version="1.1.1t-r2"):
    return {
        "asset": {
            "type": "library",
            "name": f"libcrypto1.1 {version}",
            "environment": "kubernetes",
            "location": f"image/{target}/library/libcrypto1.1",
        },
        "crypto": {"function": "library", "algorithm": "OpenSSL"},
        "library": {"name": "OpenSSL", "version": version, "package": "libcrypto1.1"},
        "evidence": f"image {target} contains libcrypto1.1 {version}",
        "confidence": "high",
    }


def test_library_drafts_are_classified_by_version(engagement, policy, fake):
    fake(make=lambda t: [library_draft(t, "1.1.1t-r2" if t == "a:1" else "3.5.2")])
    result = run(engagement, policy, now=NOW)
    risks = {f.asset.location: f.crypto.quantum_risk for f in result.findings}
    assert risks == {
        "image/a:1/library/libcrypto1.1": "no_pqc_support",
        "image/b:2/library/libcrypto1.1": "pqc_ready",
    }
    assert all(f.crypto.policy_rule == "nist/openssl-pqc-since-3.5" for f in result.findings)


def test_library_id_does_not_change_when_the_version_does(engagement, policy, fake):
    fake(make=lambda t: [library_draft(t, "1.1.1")])
    before = [f.id for f in run(engagement, policy, now=NOW).findings]
    base.unregister("fake")
    fake(make=lambda t: [library_draft(t, "3.5.0")])
    assert [f.id for f in run(engagement, policy, now=NOW).findings] == before


def exposed_engagement(exposure):
    return Engagement.model_validate(
        {
            "name": "lab",
            "tier": "small",
            "policy_profile": "nist",
            "model_mode": "off",
            "scope": {"tls": ["a:1", "b:2"]},
            "collectors": ["fake"],
            "exposure": exposure,
        }
    )


def test_declared_exposure_is_applied(policy, fake):
    fake()
    result = run(exposed_engagement({"tls/a:1": "internet"}), policy, now=NOW)
    by_name = {f.asset.name: f.enrichment for f in result.findings}
    assert by_name["a:1"].exposure == "internet"
    assert by_name["a:1"].sources == ["engagement.yaml exposure"]
    assert by_name["b:2"].exposure == "unknown"
    assert by_name["b:2"].sources == []


def test_exposure_set_by_a_collector_is_not_overridden(policy, fake):
    fake(make=lambda t: [draft(t, enrichment={"exposure": "internal", "sources": ["collector"]})])
    result = run(exposed_engagement({"tls": "internet"}), policy, now=NOW)
    assert {f.enrichment.exposure for f in result.findings} == {"internal"}
    assert all(f.enrichment.sources == ["collector"] for f in result.findings)


def test_findings_gathered_before_a_collector_fails_are_kept(engagement, policy, fake):
    def partial(target):
        yield draft(target)
        if target == "a:1":
            raise RuntimeError("forbidden half way through")

    fake(make=partial)
    result = run(engagement, policy, now=NOW)
    by_target = {s.target: s for s in result.surfaces}
    assert by_target["a:1"].status == "failed"
    assert "forbidden half way through" in by_target["a:1"].error
    assert by_target["a:1"].findings == 1
    assert sorted(f.asset.name for f in result.findings) == ["a:1", "b:2"]
    assert not result.ok


def declared_engagement(assets, exposure=None):
    return Engagement.model_validate(
        {
            "name": "lab",
            "tier": "small",
            "policy_profile": "nist",
            "model_mode": "off",
            "scope": {"tls": ["a:1", "b:2"]},
            "collectors": ["fake"],
            "assets": assets,
            "exposure": exposure or {},
        }
    )


def test_declared_facts_fill_what_is_unknown_and_say_where_they_came_from(policy, fake):
    fake()
    result = run(
        declared_engagement(
            {
                "tls/a:1": {
                    "owner": "platform",
                    "shelf_life_years": 7,
                    "changeability": "configuration",
                    "data_class": "customer",
                }
            },
            exposure={"tls/a:1": "internet"},
        ),
        policy,
        now=NOW,
    )
    by_name = {f.asset.name: f.enrichment for f in result.findings}
    a = by_name["a:1"]
    assert (a.owner, a.shelf_life_years, a.changeability, a.data_class, a.exposure) == (
        "platform",
        7,
        "configuration",
        "customer",
        "internet",
    )
    assert a.sources == [
        "engagement.yaml exposure",
        "engagement.yaml assets: owner",
        "engagement.yaml assets: data_class",
        "engagement.yaml assets: shelf_life_years",
        "engagement.yaml assets: changeability",
    ]
    assert by_name["b:2"].owner == "unknown" and by_name["b:2"].sources == []


def test_a_fact_set_by_a_collector_is_not_overridden_by_a_declaration(policy, fake):
    fake(
        make=lambda t: [draft(t, enrichment={"changeability": "vendor", "sources": ["collector"]})]
    )
    result = run(
        declared_engagement({"tls": {"changeability": "configuration", "owner": "platform"}}),
        policy,
        now=NOW,
    )
    for finding in result.findings:
        assert finding.enrichment.changeability == "vendor"
        assert finding.enrichment.owner == "platform"
        assert finding.enrichment.sources == ["collector", "engagement.yaml assets: owner"]


def test_a_declared_shelf_life_and_changeability_are_not_assumed_when_scoring(policy, fake):
    from pqc.scoring import score_findings

    fake(make=lambda t: [draft(t, algorithm="X25519", function="key_exchange", key_size=None)])
    result = run(
        declared_engagement(
            {"tls/a:1": {"shelf_life_years": 7, "changeability": "configuration"}},
            exposure={"tls": "internet"},
        ),
        policy,
        now=NOW,
    )
    by_name = {f.asset.name: f for f in score_findings(result.findings, policy)}
    assert by_name["a:1"].score_detail.assumed == []
    assert by_name["a:1"].score_detail.effort == "low"
    assert set(by_name["b:2"].score_detail.assumed) >= {"changeability"}


def test_declaring_facts_does_not_change_which_collector_a_finding_belongs_to(policy, fake):
    fake()
    result = run(declared_engagement({"tls/a:1": {"owner": "platform"}}), policy, now=NOW)
    assert [f.collector for f in result.findings] == ["fake", "fake"]
    assert all(f.id.startswith("fake:") for f in result.findings)


def test_a_declared_changeability_replaces_the_guess_made_from_a_configuration_file(policy, fake):
    guess = {"changeability": "configuration", "sources": ["changeability: a configuration file"]}
    fake(make=lambda t: [draft(t, enrichment=dict(guess, sources=list(guess["sources"])))])
    result = run(declared_engagement({"tls/a:1": {"changeability": "vendor"}}), policy, now=NOW)
    by_name = {f.asset.name: f.enrichment for f in result.findings}
    assert by_name["a:1"].changeability == "vendor"
    assert by_name["a:1"].sources == ["engagement.yaml assets: changeability"]
    assert by_name["b:2"].changeability == "configuration"
    assert by_name["b:2"].sources == guess["sources"]


def test_a_run_records_which_policy_classified_it(tmp_path, policy, engagement, fake):
    fake()
    result = run(engagement, policy, now=NOW)
    assert result.policy == policy.record() and result.policy["profile"] == "nist"
    write_outputs(result, tmp_path)
    assert json.loads((tmp_path / "run.json").read_text())["policy"] == policy.record()
