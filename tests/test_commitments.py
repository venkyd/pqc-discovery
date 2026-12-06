from datetime import date

import pytest

from pqc.accept import AcceptError
from pqc.commitments import Commitment, apply, load_commitments
from pqc.finding import Finding
from pqc.policy import load_policy
from pqc.scoring import score_findings
from tests.helpers import finding_dict

TODAY = date(2026, 12, 6)


def findings(*records):
    return score_findings([Finding.model_validate(r) for r in records], load_policy("nist"))


def kex(location="tls/a:443/key-exchange"):
    return finding_dict(
        location=location,
        function="key_exchange",
        algorithm="X25519",
        key_size=None,
        quantum_risk="hndl",
        policy_rule="nist/classical-key-establishment",
        asset_type="tls_endpoint",
    )


def commitment(record, **over):
    return Commitment.model_validate(
        {
            "finding": record["id"],
            "owner": "platform team",
            "path": "tls-key-exchange",
            "by": "2027-03-31",
            **over,
        }
    )


def write(tmp_path, text):
    path = tmp_path / "commitments.yaml"
    path.write_text(text)
    return path


@pytest.mark.parametrize("text", [None, "", "# none yet\n", "commitments:\n", "commitments: []\n"])
def test_no_file_or_no_entries_means_no_commitments(tmp_path, text):
    path = tmp_path / "commitments.yaml"
    if text is not None:
        path.write_text(text)
    assert load_commitments(path) == []


def test_the_file_lists_a_finding_an_owner_a_path_and_a_date(tmp_path):
    path = write(
        tmp_path,
        (
            "commitments:\n  - finding: tls:0123456789ab\n    owner: platform team\n"
            "    path: tls-key-exchange\n    by: 2027-03-31\n"
        ),
    )
    (entry,) = load_commitments(path)
    assert (entry.finding, entry.owner, entry.path, entry.by) == (
        "tls:0123456789ab",
        "platform team",
        "tls-key-exchange",
        date(2027, 3, 31),
    )


ENTRY = "finding: 'tls:0123456789ab', owner: ops, path: tls-key-exchange, by: 2027-03-31"


@pytest.mark.parametrize(
    "text",
    [
        "- finding: tls:0123456789ab\n",
        "commitments:\n  - {" + ENTRY.replace("tls:0123456789ab", "nope") + "}\n",
        "commitments:\n  - {" + ENTRY.replace("tls-key-exchange", "rewrite-it") + "}\n",
        "commitments:\n  - {" + ENTRY.replace("2027-03-31", "next year") + "}\n",
        "commitments:\n  - {" + ENTRY.replace("2027-03-31", "2027-03-31T10:30:00") + "}\n",
        "commitments:\n  - {" + ENTRY.replace("owner: ops", 'owner: "a\\nb"') + "}\n",
        "commitments:\n  - {" + ENTRY.replace(", owner: ops", "") + "}\n",
        "commitments:\n  - {" + ENTRY + ", note: x}\n",
        "commitments:\n  - {" + ENTRY + "}\n  - {" + ENTRY + "}\n",
        "commitments: " + "[" * 5000 + "]" * 5000 + "\n",
        "commitments: [\n",
    ],
)
def test_a_file_that_is_not_well_formed_is_refused_in_one_line(tmp_path, text):
    with pytest.raises(AcceptError) as error:
        load_commitments(write(tmp_path, text))
    assert "commitments.yaml" in str(error.value) and len(str(error.value)) < 600
    assert "\n" not in str(error.value)


def test_a_committed_finding_is_marked_and_keeps_its_score():
    (finding,) = findings(kex())
    out, notes = apply([finding], [commitment(kex())], TODAY, {"tls"})
    assert notes == []
    mark = out[0].commitment
    assert (mark.owner, mark.path, mark.by, mark.overdue) == (
        "platform team",
        "tls-key-exchange",
        "2027-03-31",
        False,
    )
    assert out[0].model_copy(update={"commitment": None}) == finding


def test_a_commitment_is_overdue_the_day_after_its_date():
    (finding,) = findings(kex())
    due_today, quiet = apply([finding], [commitment(kex(), by="2026-12-06")], TODAY, {"tls"})
    late, notes = apply([finding], [commitment(kex(), by="2026-12-05")], TODAY, {"tls"})
    assert due_today[0].commitment.overdue is False and quiet == []
    assert late[0].commitment.overdue is True
    assert notes == [f"1 commitment is past its date: {finding.id}"]


def test_a_commitment_the_run_did_not_find_is_noted_as_possibly_fixed():
    (finding,) = findings(kex())
    gone = Commitment(
        finding="tls:0123456789ab", owner="ops", path="tls-key-exchange", by=date(2027, 1, 1)
    )
    _, quiet = apply([finding], [gone], TODAY, {"code"})
    _, noted = apply([finding], [gone], TODAY, {"tls"})
    assert quiet == []
    assert noted == [
        "commitments.yaml names tls:0123456789ab, which this run did not find; "
        "if it was fixed, remove the entry"
    ]


def test_a_finding_triage_renamed_is_committed_under_its_original_id():
    record = kex()
    renamed = finding_dict(
        location="tls/a:443/key-exchange",
        function="key_exchange",
        algorithm="ECDH",
        key_size=None,
        quantum_risk="hndl",
        policy_rule="nist/classical-key-establishment",
        asset_type="tls_endpoint",
        triage={
            "verdict": "true_positive",
            "original_id": record["id"],
            "original_algorithm": "X25519",
        },
    )
    out, notes = apply(findings(renamed), [commitment(record)], TODAY, {"tls"})
    assert out[0].commitment is not None and notes == []


def test_a_commitment_on_a_finding_outside_the_backlog_is_explained_not_called_late():
    record = {**kex(), "accepted": {"reason": "Decommissioned in March.", "by": "ops"}}
    (finding,) = findings(record)
    out, notes = apply([finding], [commitment(kex(), by="2020-01-01")], TODAY, {"tls"})
    assert out[0].commitment is None
    assert notes == [
        f"commitments.yaml names {finding.id}, which is not in the backlog "
        "(accepted, dismissed or needing no action); remove the entry"
    ]
