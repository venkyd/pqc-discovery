from pqc.engagement import Engagement
from pqc.engine import SurfaceResult
from pqc.finding import Finding
from pqc.policy import load_policy
from pqc.report import Narrative, backlog, build_report, draft_issues
from pqc.scoring import score_findings
from tests.helpers import finding_dict

ENGAGEMENT = Engagement.model_validate(
    {
        "name": "lab",
        "tier": "small",
        "policy_profile": "nist",
        "model_mode": "off",
        "scope": {"tls": ["a:443"]},
        "collectors": ["tls"],
    }
)
SURFACES = [
    SurfaceResult("tls", "a:443", "ok", findings=2),
    SurfaceResult("k8s", "prod", "failed", error="KubectlError: Unauthorized"),
]
CERT = {"not_before": "2026-01-01", "not_after": "2036-01-01", "issuer": "CN=x", "subject": "CN=x"}


def scored(*records):
    return score_findings([Finding.model_validate(r) for r in records], load_policy("nist"))


def kex(location="tls/a:443/key-exchange", **enrichment):
    return finding_dict(
        location=location,
        function="key_exchange",
        algorithm="X25519",
        key_size=None,
        quantum_risk="hndl",
        policy_rule="nist/classical-key-establishment",
        asset_type="tls_endpoint",
        enrichment=enrichment or {"exposure": "internet"},
    )


def cert(location="tls/a:443/cert/0", **over):
    return finding_dict(location=location, certificate=CERT, **over)


def hybrid():
    return finding_dict(
        location="tls/b:443/key-exchange",
        function="key_exchange",
        algorithm="X25519MLKEM768",
        key_size=None,
        quantum_risk="hybrid",
        policy_rule="nist/hybrid-key-establishment",
        asset_type="tls_endpoint",
    )


def wrapped(verdict=None):
    record = finding_dict(
        collector="code",
        location="repo/payments/vault.py#dynamic-crypto-import-1",
        function="unknown",
        algorithm="unknown",
        key_size=None,
        quantum_risk="unknown",
        policy_rule="nist/unmatched",
        asset_type="source_code",
        confidence="low",
    )
    if verdict:
        record["triage"] = {
            "verdict": verdict,
            "original_id": record["id"],
            "original_algorithm": "unknown",
        }
    return record


def report(findings, notes=(), narrative=None, top=10):
    return build_report(ENGAGEMENT, "run-1", SURFACES, findings, list(notes), narrative, top)


def test_backlog_is_ranked_and_leaves_out_what_needs_no_action():
    findings = scored(cert(), hybrid(), kex())
    assert [f.asset.location for f in backlog(findings)] == [
        "tls/a:443/key-exchange",
        "tls/a:443/cert/0",
    ]


def test_the_ranked_table_is_in_rank_order_with_scores_and_ids():
    findings = scored(cert(), kex())
    text = report(findings)
    first, second = backlog(findings)
    assert "## Ranked backlog" in text
    assert "| 1 | 100.0 | high | hndl | `tls/a:443/key-exchange` | X25519 |" in text
    assert "| 2 | 60.0 | high | signature | `tls/a:443/cert/0` | RSA 2048 |" in text
    assert text.index(first.id) < text.index(second.id)


def test_summary_counts_and_coverage_come_from_the_run():
    text = report(scored(cert(), kex(), hybrid()))
    assert "# PQC discovery report: lab" in text
    assert "3 findings from 1 of 2 surfaces. 2 need action" in text
    assert "| k8s | prod | failed | KubectlError: Unauthorized |" in text
    assert "| tls | a:443 | ok | 2 findings |" in text
    assert "| Hybrid (classical with PQC) | 1 |" in text


def test_assumed_values_are_called_out():
    text = report(scored(kex()))
    assert "1 of those are ranked using assumed values" in text
    assert "shelf_life_years, changeability" in text
    assert "## Assumptions" in text


def test_cells_cannot_break_the_table():
    text = report(scored(kex(owner="team|a\nb", exposure="internet")))
    assert "team\\|a b" in text


def test_low_confidence_hits_are_listed_for_triage():
    text = report(scored(wrapped(), wrapped("undetermined") | {"evidence": "x"}))
    assert "## Needs triage" in text
    assert "`repo/payments/vault.py#dynamic-crypto-import-1`" in text


def test_dismissed_findings_are_listed_for_confirmation_and_not_ranked():
    findings = scored(wrapped("false_positive"), kex())
    assert [f.asset.location for f in backlog(findings)] == ["tls/a:443/key-exchange"]
    text = report(findings)
    section = text[text.index("## Dismissed by triage") :]
    assert "repo/payments/vault.py#dynamic-crypto-import-1" in section
    assert "confirm" in section


def test_a_run_with_nothing_to_act_on_still_renders():
    for findings in (scored(hybrid()), []):
        text = report(findings)
        assert "No findings need action." in text
        assert "## Coverage" in text
        assert draft_issues(findings) == {}


def test_only_the_top_items_are_tabled():
    findings = scored(*[kex(location=f"tls/h{i}:443/key-exchange") for i in range(12)])
    text = report(findings, top=10)
    assert "| 10 |" in text and "| 11 |" not in text
    assert "2 more are in `findings.json`" in text


def test_notes_are_shown():
    text = report(scored(kex()), notes=["model mode is off: triage and enrichment were skipped"])
    assert "## Notes" in text
    assert "- model mode is off: triage and enrichment were skipped" in text
    assert "## Notes" not in report(scored(kex()))


def test_narrative_is_inserted_and_labelled():
    findings = scored(kex(), cert())
    top = backlog(findings)[0]
    narrative = Narrative(
        summary=[f"The exposed endpoint leads [{top.id}]."],
        items={top.id: "Recorded traffic can be decrypted later."},
    )
    text = report(findings, narrative=narrative)
    assert "written by a model" in text
    assert f"The exposed endpoint leads [{top.id}]." in text
    assert f"- `{top.id}`: Recorded traffic can be decrypted later." in text
    assert "written by a model" not in report(findings)


def test_the_report_is_the_same_for_the_same_input():
    findings = scored(kex(), cert(), hybrid())
    assert report(findings) == report(findings)


def test_issue_drafts_for_the_top_items():
    findings = scored(cert(), kex(), hybrid())
    first, second = backlog(findings)
    drafts = draft_issues(findings)
    assert list(drafts) == [
        f"01-{first.id.replace(':', '-')}.md",
        f"02-{second.id.replace(':', '-')}.md",
    ]
    body = drafts[f"01-{first.id.replace(':', '-')}.md"]
    assert body.startswith("---\n")
    assert "labels: [needs-review, pqc]" in body
    assert f"finding: {first.id}" in body
    assert "tls/a:443/key-exchange" in body
    assert first.evidence in body
    assert "hybrid group" in body
    assert "Needs human review" in body
    assert list(draft_issues(findings, top=1)) == [f"01-{first.id.replace(':', '-')}.md"]


def test_an_issue_draft_carries_the_narrative_note_when_there_is_one():
    findings = scored(kex())
    (finding,) = backlog(findings)
    narrative = Narrative(items={finding.id: "Recorded traffic can be decrypted later."})
    (body,) = draft_issues(findings, narrative).values()
    assert "Recorded traffic can be decrypted later." in body
    (plain,) = draft_issues(findings).values()
    assert "Recorded traffic" not in plain


def test_markup_in_an_owner_or_a_note_is_escaped():
    findings = scored(kex(owner="[team](https://evil.example/x)", exposure="internet"))
    text = report(findings, notes=["skipped: <img src=x> [a](https://evil.example/y) `z`"])
    assert "](https://evil.example" not in text
    assert "\\<img" in text and " <img" not in text
    assert "\\[team\\]" in text
    draft = next(iter(draft_issues(findings).values()))
    assert "](https://evil.example" not in draft


def resolved_by_triage(algorithm, risk, rule):
    record = finding_dict(
        collector="code",
        location="repo/payments/vault.py#dynamic-crypto-import-1",
        function="key_generation",
        algorithm=algorithm,
        key_size=None,
        quantum_risk=risk,
        policy_rule=rule,
        asset_type="source_code",
        confidence="medium",
    )
    record["triage"] = {
        "verdict": "true_positive",
        "original_id": "code:000000000000",
        "original_algorithm": "unknown",
    }
    return record


def test_what_triage_resolved_is_listed_even_when_it_needs_no_action():
    findings = scored(resolved_by_triage("ML-KEM-768", "pqc", "nist/pqc"), kex())
    assert [f.asset.location for f in backlog(findings)] == ["tls/a:443/key-exchange"]
    text = report(findings)
    section = text[text.index("## Resolved by triage") :]
    assert "repo/payments/vault.py#dynamic-crypto-import-1" in section
    assert "ML-KEM-768" in section and "unknown" in section
    assert "needs no action" in section and "confirm" in section


def test_no_triage_section_when_triage_resolved_nothing():
    assert "## Resolved by triage" not in report(scored(kex()))


def draft_kyber():
    return finding_dict(
        location="tls/c:443/key-exchange",
        function="key_exchange",
        algorithm="X25519Kyber768Draft00",
        key_size=None,
        quantum_risk="pre_standard",
        policy_rule="nist/pre-standard-pqc",
        asset_type="tls_endpoint",
        enrichment={"exposure": "internet"},
    )


def test_a_pre_standard_algorithm_needs_action_and_says_what():
    findings = scored(draft_kyber(), kex())
    assert [f.score for f in backlog(findings)] == [100.0, 30.0]
    text = report(findings)
    assert "| Pre-standard PQC (a draft of ML-KEM, ML-DSA or SLH-DSA) | 1 |" in text
    (issue,) = [body for name, body in draft_issues(findings).items() if name.startswith("02-")]
    assert "final standard" in issue


def accepted_md5(reason="Names cache entries; protects nothing."):
    return finding_dict(
        collector="code",
        location="repo/payments/cache.py#md5-hash-1",
        function="hash",
        algorithm="MD5",
        key_size=None,
        quantum_risk="weakened",
        policy_rule="nist/weak-hash",
        asset_type="source_code",
        confidence="medium",
        accepted={"reason": reason, "by": "platform team", "until": "2027-12-31"},
    )


def test_an_accepted_finding_leaves_the_backlog_and_is_listed_with_its_reason():
    findings = scored(accepted_md5(), kex())
    assert [f.asset.location for f in backlog(findings)] == ["tls/a:443/key-exchange"]
    assert len(draft_issues(findings)) == 1
    text = report(findings)
    assert "2 findings from 1 of 2 surfaces. 1 need action" in text
    assert "1 accepted with a recorded reason." in text
    section = text[text.index("## Accepted") :]
    assert "repo/payments/cache.py#md5-hash-1" in section
    assert (
        "Names cache entries; protects nothing. Accepted by platform team, until 2027-12-31."
        in section
    )
    assert "| Weakened symmetric key or hash | 1 |" in text


def test_a_reason_cannot_add_markup_to_the_report():
    text = report(scored(accepted_md5(reason="see [here](http://evil.example) <b>now</b>")))
    assert "[here](http" not in text and "<b>" not in text


def test_no_accepted_section_when_nothing_is_accepted():
    assert "## Accepted" not in report(scored(kex()))


def test_who_accepted_and_until_when_cannot_add_markup_either():
    record = accepted_md5()
    record["accepted"].update(by="<b>ops</b> [x](http://evil.example)", until="`2027`")
    text = report(scored(record))
    assert "<b>" not in text and "[x](http" not in text and "until `2027`" not in text


def committed(record, by="2027-03-31", overdue=False, owner="platform team"):
    return {
        **record,
        "commitment": {"owner": owner, "path": "tls-key-exchange", "by": by, "overdue": overdue},
    }


def test_the_report_says_who_has_committed_to_what_by_when():
    findings = scored(committed(kex()), cert())
    text = report(findings)
    section = text[text.index("## Commitments") :].split("\n## ")[0]
    assert "1 of 2 backlog items have an owner, a migration path and a date." in section
    assert (
        "| 2027-03-31 | platform team | `tls-key-exchange` | `tls/a:443/key-exchange` |" in section
    )
    assert "overdue" not in section
    assert "No commitment yet, highest ranked first: `tls/a:443/cert/0`" in section


def test_an_overdue_commitment_is_marked_and_counted():
    findings = scored(committed(kex(), by="2026-11-30", overdue=True))
    section = report(findings).split("## Commitments")[1].split("\n## ")[0]
    assert (
        "1 of 1 backlog items have an owner, a migration path and a date. 1 is past its date."
        in section
    )
    assert (
        "| 2026-11-30 | platform team | `tls-key-exchange` | `tls/a:443/key-exchange` |" in section
    )
    assert "| **overdue** |" in section


def test_a_backlog_with_no_commitments_says_so_and_points_at_the_file():
    section = report(scored(kex())).split("## Commitments")[1].split("\n## ")[0]
    assert "0 of 1 backlog items have an owner, a migration path and a date." in section
    assert "`commitments.yaml`" in section
    assert "## Commitments" not in report(scored(hybrid()))


def test_an_accepted_finding_is_not_an_open_commitment():
    record = committed(accepted_md5())
    text = report(scored(record, kex()))
    section = text.split("## Commitments")[1].split("\n## ")[0]
    assert "0 of 1 backlog items" in section and "cache.py" not in section


def test_a_commitment_owner_cannot_add_markup_and_an_issue_draft_carries_it():
    findings = scored(committed(kex(), owner="<b>ops</b> [x](http://evil.example)"))
    assert "<b>" not in report(findings) and "[x](http" not in report(findings)
    (issue,) = draft_issues(scored(committed(kex()))).values()
    assert "**Committed:** platform team, path `tls-key-exchange`, by 2027-03-31" in issue


def test_quick_wins_are_classical_key_exchange_a_configuration_change_can_fix():
    easy = kex(exposure="internet", changeability="configuration")
    hard = kex(location="tls/b:443/key-exchange", exposure="internet", changeability="vendor")
    unknown = kex(location="tls/c:443/key-exchange", exposure="internet")
    text = report(scored(easy, hard, unknown, cert()))
    section = text.split("## Quick wins")[1].split("\n## ")[0]
    assert "`tls/a:443/key-exchange`" in section
    assert "tls/b:443" not in section and "tls/c:443" not in section and "cert/0" not in section
    assert "## Quick wins" not in report(scored(hard, cert()))


def test_signatures_and_certificates_are_listed_as_their_own_track():
    text = report(scored(kex(), cert(), cert(location="tls/b:443/cert/0")))
    section = text.split("## Signatures, certificates and identity")[1].split("\n## ")[0]
    assert "| 1 | 60.0 | `tls/a:443/cert/0` | RSA 2048 | 2036-01-01 |" in section
    assert "`tls/b:443/cert/0`" in section and "key-exchange" not in section
    assert "## Signatures, certificates and identity" not in report(scored(kex()))


def test_the_report_names_the_policy_version_and_an_adequate_finding_needs_no_action():
    aes = finding_dict(
        collector="code",
        location="repo/auth/session.js#aes-128-cipher-1",
        function="symmetric",
        algorithm="AES",
        key_size=128,
        quantum_risk="adequate",
        policy_rule="nist/symmetric-aes",
        asset_type="source_code",
    )
    record = {"profile": "nist", "version": "2026-12-06", "digest": "0123456789ab"}
    text = build_report(ENGAGEMENT, "run-1", SURFACES, scored(aes, kex()), [], policy=record)
    assert "Policy profile `nist`, version `2026-12-06` (`0123456789ab`)" in text
    assert "| Adequate against a quantum attacker | 1 |" in text
    assert "session.js" not in text.split("## Ranked backlog")[1].split("\n## ")[0]
    assert "1 need action" in text
