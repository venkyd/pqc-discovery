from datetime import date

import pytest

from pqc.accept import AcceptError, Acceptance, apply, load_accepted
from pqc.finding import Finding
from pqc.policy import load_policy
from pqc.scoring import score_findings
from tests.helpers import finding_dict

TODAY = date(2026, 12, 6)


def findings(*records):
    return score_findings([Finding.model_validate(r) for r in records], load_policy("nist"))


def md5():
    return finding_dict(
        collector="code", location="repo/payments/cache.py#md5-hash-1", function="hash",
        algorithm="MD5", key_size=None, quantum_risk="weakened", policy_rule="nist/weak-hash",
        asset_type="source_code", confidence="medium",
    )


def acceptance(record, **over):
    return Acceptance.model_validate(
        {"finding": record["id"], "reason": "Names cache entries; protects nothing.",
         "by": "platform team", **over})


def write(tmp_path, text):
    path = tmp_path / "accepted.yaml"
    path.write_text(text)
    return path


def test_a_missing_file_means_nothing_is_accepted(tmp_path):
    assert load_accepted(tmp_path / "accepted.yaml") == []


def test_the_file_lists_a_finding_a_reason_and_who_accepted_it(tmp_path):
    path = write(tmp_path, (
        "accepted:\n  - finding: code:0123456789ab\n"
        "    reason: Names cache entries; protects nothing.\n"
        "    by: platform team\n    until: 2027-12-31\n"))
    (entry,) = load_accepted(path)
    assert (entry.finding, entry.by, entry.until) == (
        "code:0123456789ab", "platform team", date(2027, 12, 31))


@pytest.mark.parametrize(
    "text",
    ["- finding: code:0123456789ab\n",                                   # not a mapping
     "accepted:\n  - finding: nope\n    reason: long enough reason\n    by: me\n",
     "accepted:\n  - finding: code:0123456789ab\n    reason: short\n    by: me\n",
     "accepted:\n  - finding: code:0123456789ab\n    reason: long enough reason\n",
     "accepted:\n  - finding: code:0123456789ab\n    reason: \"two\\nlines of reason\"\n    by: me\n",
     "accepted:\n  - finding: code:0123456789ab\n    reason: long enough reason\n    by: me\n"
     "    extra: 1\n",
     "accepted:\n"
     "  - {finding: 'code:0123456789ab', reason: long enough reason, by: me}\n"
     "  - {finding: 'code:0123456789ab', reason: another long reason, by: me}\n",
     "accepted: [\n"],
)
def test_a_file_that_is_not_well_formed_is_refused(tmp_path, text):
    with pytest.raises(AcceptError, match="accepted.yaml"):
        load_accepted(write(tmp_path, text))


def test_an_accepted_finding_is_marked_and_everything_else_is_untouched():
    (finding,) = findings(md5())
    out, notes = apply([finding], [acceptance(md5())], TODAY, {"code"})
    assert notes == []
    assert out[0].accepted.reason == "Names cache entries; protects nothing."
    assert out[0].accepted.by == "platform team" and out[0].accepted.until is None
    assert out[0].model_copy(update={"accepted": None}) == finding


def test_an_acceptance_that_has_ended_puts_the_finding_back_with_a_note():
    (finding,) = findings(md5())
    out, notes = apply([finding], [acceptance(md5(), until="2026-12-05")], TODAY, {"code"})
    assert out == [finding]
    assert notes == [f"the acceptance of {finding.id} ended on 2026-12-05; "
                     "it is back in the backlog"]
    still, _ = apply([finding], [acceptance(md5(), until="2026-12-06")], TODAY, {"code"})
    assert still[0].accepted.until == "2026-12-06"


def test_an_acceptance_the_run_did_not_find_is_noted_only_for_collectors_that_ran():
    (finding,) = findings(md5())
    other = Acceptance(finding="tls:0123456789ab", reason="Decommissioned next month.", by="ops")
    _, quiet = apply([finding], [other], TODAY, {"code"})
    _, noted = apply([finding], [other], TODAY, {"code", "tls"})
    assert quiet == []
    assert noted == ["accepted.yaml names tls:0123456789ab, which this run did not find"]


def test_a_finding_triage_renamed_is_accepted_under_its_original_id():
    record = md5()
    renamed = finding_dict(
        collector="code", location="repo/payments/cache.py#md5-hash-1", function="hash",
        algorithm="SHA-1", key_size=None, quantum_risk="weakened", policy_rule="nist/weak-hash",
        asset_type="source_code",
        triage={"verdict": "true_positive", "original_id": record["id"],
                "original_algorithm": "MD5"},
    )
    out, notes = apply(findings(renamed), [acceptance(record)], TODAY, {"code"})
    assert out[0].accepted is not None and notes == []
