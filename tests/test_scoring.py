import pytest

from pqc.finding import Finding
from pqc.policy import PolicyError, load_policy
from pqc.scoring import ScoringError, rank, score_findings
from tests.helpers import finding_dict


@pytest.fixture(scope="module")
def nist():
    return load_policy("nist")


def kex(
    exposure="internet", shelf="unknown", changeability="unknown", location="tls/a:443/key-exchange"
):
    return Finding.model_validate(
        finding_dict(
            location=location,
            function="key_exchange",
            algorithm="X25519",
            key_size=None,
            quantum_risk="hndl",
            policy_rule="nist/classical-key-establishment",
            asset_type="tls_endpoint",
            enrichment={
                "exposure": exposure,
                "shelf_life_years": shelf,
                "changeability": changeability,
            },
        )
    )


def cert(not_after, exposure="internet", location="tls/a:443/cert/0"):
    certificate = None
    if not_after is not None:
        certificate = {
            "not_before": "2026-01-01",
            "not_after": not_after,
            "issuer": "CN=x",
            "subject": "CN=x",
        }
    return Finding.model_validate(
        finding_dict(location=location, certificate=certificate, enrichment={"exposure": exposure})
    )


def other(risk, rule, exposure="internet", **over):
    return Finding.model_validate(
        finding_dict(quantum_risk=risk, policy_rule=rule, enrichment={"exposure": exposure}, **over)
    )


def one(finding, policy):
    (scored,) = score_findings([finding], policy)
    return scored


@pytest.mark.parametrize(
    "finding,expected",
    [
        (kex("internet", 10), 100.0),
        (kex("internet", 25), 100.0),
        (kex("internet", 7), 80.0),
        (kex("internet", 5), 80.0),
        (kex("internet", 2), 50.0),
        (kex("internet", 0), 50.0),
        (kex("internal", 10), 70.0),
        (kex("internal", 7), 56.0),
        (cert("2036-12-02"), 60.0),
        (cert("2035-01-01"), 60.0),
        (cert("2034-12-31"), 48.0),
        (cert("2030-01-01"), 48.0),
        (cert("2029-12-31"), 30.0),
        (cert("2036-12-02", exposure="internal"), 42.0),
        (other("weakened", "nist/weak-symmetric"), 40.0),
        (other("unknown", "nist/unmatched", exposure="internal"), 21.0),
    ],
)
def test_scores(nist, finding, expected):
    assert one(finding, nist).score == expected


def test_library_without_pqc_scores_by_exposure_only(nist):
    lib = Finding.model_validate(
        finding_dict(
            collector="k8s",
            location="image/a:1/library/libssl",
            function="library",
            algorithm="OpenSSL",
            key_size=None,
            quantum_risk="no_pqc_support",
            policy_rule="nist/openssl-pqc-since-3.5",
            asset_type="library",
            library={"name": "OpenSSL", "version": "1.1.1", "package": "libssl"},
            enrichment={"exposure": "internal"},
        )
    )
    scored = one(lib, nist)
    assert scored.score == 35.0
    assert scored.score_detail.factors == {"risk_weight": 50.0, "exposure": 0.7}


@pytest.mark.parametrize(
    "risk,rule", [("hybrid", "nist/hybrid-key-establishment"), ("pqc", "nist/pqc-signature")]
)
def test_hybrid_and_pqc_score_zero_with_no_assumptions(nist, risk, rule):
    scored = one(other(risk, rule, exposure="unknown"), nist)
    assert scored.score == 0.0
    assert scored.score_detail.assumed == []


def test_unknown_inputs_use_the_policy_defaults_and_are_marked(nist):
    scored = one(kex("unknown", "unknown"), nist)
    assert scored.score == 100.0
    assert scored.score_detail.assumed == ["exposure", "shelf_life_years", "changeability"]
    assert scored.score_detail.factors == {"risk_weight": 100.0, "exposure": 1.0, "shelf_life": 1.0}


def test_known_inputs_are_not_marked(nist):
    scored = one(kex("internal", 7, "configuration"), nist)
    assert scored.score_detail.assumed == []
    assert scored.score_detail.effort == "low"


def test_a_signature_with_no_expiry_assumes_a_long_life(nist):
    scored = one(cert(None), nist)
    assert scored.score == 60.0
    assert scored.score_detail.assumed == ["lifetime", "changeability"]


@pytest.mark.parametrize("bad", ["soon", "", "2036-13-45", "12/02/2036"])
def test_a_certificate_date_that_is_not_a_date_is_treated_as_no_expiry(nist, bad):
    scored = one(cert(bad), nist)
    assert scored.score == 60.0
    assert "lifetime" in scored.score_detail.assumed


@pytest.mark.parametrize("value", ["partner", "", "INTERNET"])
def test_an_exposure_the_policy_does_not_list_is_assumed(nist, value):
    scored = one(kex(value, 10), nist)
    assert scored.score == 100.0
    assert scored.score_detail.assumed[0] == "exposure"


def test_a_negative_shelf_life_does_not_crash(nist):
    assert one(kex("internet", -3), nist).score == 50.0


@pytest.mark.parametrize(
    "changeability,effort,assumed",
    [
        ("configuration", "low", False),
        ("own", "medium", False),
        ("vendor", "high", False),
        ("hardware", "very_high", False),
        ("unknown", "high", True),
        ("something-else", "high", True),
    ],
)
def test_effort_comes_from_changeability(nist, changeability, effort, assumed):
    detail = one(kex("internet", 10, changeability), nist).score_detail
    assert detail.effort == effort
    assert ("changeability" in detail.assumed) is assumed


def test_scoring_is_deterministic_and_leaves_its_input_alone(nist):
    findings = [kex(), cert("2036-01-01"), cert(None, location="tls/b:1/cert/0")]
    first = [f.model_dump() for f in score_findings(findings, nist)]
    second = [f.model_dump() for f in score_findings(findings, nist)]
    assert first == second
    assert all(f.score is None and f.score_detail is None for f in findings)


def test_rank_orders_by_score_then_fewer_assumptions_then_id(nist):
    declared = kex("internet", "unknown", location="tls/z:443/key-exchange")
    guessed = kex("unknown", "unknown", location="tls/a:443/key-exchange")
    lower = cert("2036-01-01")
    ranked = rank(score_findings([lower, guessed, declared], nist))
    assert [f.asset.location for f in ranked] == [
        "tls/z:443/key-exchange",
        "tls/a:443/key-exchange",
        "tls/a:443/cert/0",
    ]
    twins = rank(
        score_findings(
            [kex(location="tls/b:1/key-exchange"), kex(location="tls/c:1/key-exchange")], nist
        )
    )
    assert [f.id for f in twins] == sorted(f.id for f in twins)


def test_rank_refuses_unscored_findings():
    with pytest.raises(ScoringError, match="scored"):
        rank([kex()])


def test_policy_without_a_scoring_section_cannot_score(tmp_path):
    (tmp_path / "bare.yaml").write_text(
        "profile: bare\nrules:\n  - {id: r, algorithms: [RSA], quantum_risk: hndl}\n"
    )
    with pytest.raises(ScoringError, match="scoring"):
        score_findings([kex()], load_policy("bare", tmp_path))


SCORING = """
scoring:
  risk_weight: {hndl: 100, signature: 60, no_pqc_support: 50, weakened: 40, pre_standard: 30, adequate: 0, unknown: 30, hybrid: 0, pqc: 0, pqc_ready: 0}
  exposure_factor: {internet: 1.0, internal: 0.7}
  shelf_life_factor: [{min_years: 0, factor: 0.5}]
  lifetime_factor: [{expires_from: "0001-01-01", factor: 0.5}]
  effort: {own: medium}
  defaults: {exposure: internet, shelf_life_years: 10, lifetime_factor: 1.0, effort: high}
"""


@pytest.mark.parametrize(
    "old,new,message",
    [
        ("pqc_ready: 0}", "}", "pqc_ready"),
        ("{min_years: 0, factor: 0.5}", "{min_years: 5, factor: 0.5}", "min_years 0"),
        ('expires_from: "0001-01-01"', 'expires_from: "2030-01-01"', "0001-01-01"),
        ('expires_from: "0001-01-01"', 'expires_from: "later"', "date"),
        ("exposure: internet,", "exposure: partner,", "exposure"),
        ("effort: high}", "effort: enormous}", "effort"),
    ],
)
def test_incomplete_scoring_sections_are_rejected(tmp_path, old, new, message):
    assert old in SCORING
    (tmp_path / "p.yaml").write_text(
        "profile: p\nrules:\n  - {id: r, algorithms: [RSA], quantum_risk: hndl}\n"
        + SCORING.replace(old, new)
    )
    with pytest.raises(PolicyError, match=message):
        load_policy("p", tmp_path)


def test_a_complete_scoring_section_loads(tmp_path):
    (tmp_path / "p.yaml").write_text(
        "profile: p\nrules:\n  - {id: r, algorithms: [RSA], quantum_risk: hndl}\n" + SCORING
    )
    assert load_policy("p", tmp_path).scoring.risk_weight["hndl"] == 100
