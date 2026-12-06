"""Deterministic priority and effort for each finding.

Everything here is a pure function of a finding and the policy file. No model,
no clock: the same inputs give the same scores on every run.
"""

from __future__ import annotations

from datetime import date

from pqc.finding import Finding, ScoreDetail
from pqc.policy import Policy, Scoring


class ScoringError(Exception):
    pass


def _is_a_date(text: str) -> bool:
    try:
        date.fromisoformat(text)
    except (TypeError, ValueError):
        return False
    return len(text) == 10


def _score(finding: Finding, scoring: Scoring) -> tuple[float, ScoreDetail]:
    enrichment = finding.enrichment
    risk = finding.crypto.quantum_risk
    weight = float(scoring.risk_weight[risk])
    factors: dict[str, float] = {"risk_weight": weight}
    assumed: list[str] = []

    effort = scoring.effort.get(enrichment.changeability)
    effort_assumed = effort is None
    if effort is None:
        effort = scoring.defaults.effort
    if weight == 0:
        return 0.0, ScoreDetail(effort=effort, assumed=[], factors=factors)

    exposure = enrichment.exposure
    if exposure not in scoring.exposure_factor:
        exposure = scoring.defaults.exposure
        assumed.append("exposure")
    factors["exposure"] = float(scoring.exposure_factor[exposure])

    if risk == "hndl":
        years = enrichment.shelf_life_years
        if not isinstance(years, int) or isinstance(years, bool):
            years = scoring.defaults.shelf_life_years
            assumed.append("shelf_life_years")
        bands = sorted(scoring.shelf_life_factor, key=lambda b: b.min_years, reverse=True)
        factors["shelf_life"] = next(
            (b.factor for b in bands if years >= b.min_years), bands[-1].factor
        )
    elif risk == "signature":
        certificate = finding.certificate
        if certificate is not None and _is_a_date(certificate.not_after):
            bands = sorted(scoring.lifetime_factor, key=lambda b: b.expires_from, reverse=True)
            factors["lifetime"] = next(
                (b.factor for b in bands if certificate.not_after >= b.expires_from),
                bands[-1].factor,
            )
        else:
            factors["lifetime"] = scoring.defaults.lifetime_factor
            assumed.append("lifetime")

    if effort_assumed:
        assumed.append("changeability")
    score = weight
    for name, value in factors.items():
        if name != "risk_weight":
            score *= value
    return round(score, 1), ScoreDetail(effort=effort, assumed=assumed, factors=factors)


def score_findings(findings: list[Finding], policy: Policy) -> list[Finding]:
    if policy.scoring is None:
        raise ScoringError(f"policy profile {policy.profile!r} has no scoring section")
    scored = []
    for finding in findings:
        score, detail = _score(finding, policy.scoring)
        scored.append(finding.model_copy(update={"score": score, "score_detail": detail}))
    return scored


def rank(findings: list[Finding]) -> list[Finding]:
    """Highest priority first. Ties: the one resting on fewer assumptions, then id."""
    if any(f.score is None or f.score_detail is None for f in findings):
        raise ScoringError("findings must be scored before they are ranked")
    return sorted(findings, key=lambda f: (-f.score, len(f.score_detail.assumed), f.id))
