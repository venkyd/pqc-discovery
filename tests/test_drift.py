import json

import pytest
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

from pqc.cbom import build_cbom
from pqc.drift import (
    FAILING_RISKS,
    DriftError,
    compare,
    entries,
    load_cbom,
    load_surfaces,
    merge_baseline,
)
from pqc.finding import Finding
from tests.helpers import finding_dict

CERT = finding_dict()
KEX = finding_dict(
    location="tls/a:443/key-exchange",
    function="key_exchange",
    algorithm="X25519",
    key_size=None,
    quantum_risk="hndl",
    policy_rule="nist/classical-key-establishment",
    asset_type="tls_endpoint",
)
HYBRID = finding_dict(
    location="tls/b:443/key-exchange",
    function="key_exchange",
    algorithm="X25519MLKEM768",
    key_size=None,
    quantum_risk="hybrid",
    policy_rule="nist/hybrid-key-establishment",
    asset_type="tls_endpoint",
)
KEYGEN = finding_dict(
    collector="code",
    location="repo/app/keys.py#rsa-keygen-1",
    function="key_generation",
    quantum_risk="hndl",
    policy_rule="nist/classical-key-establishment",
    asset_type="source_code",
)
MD5 = finding_dict(
    collector="code",
    location="repo/app/digest.py#md5-1",
    function="hash",
    algorithm="MD5",
    key_size=None,
    quantum_risk="weakened",
    policy_rule="nist/weak-symmetric",
    asset_type="source_code",
)
WRAPPED = finding_dict(
    collector="code",
    location="repo/app/vault.py#dynamic-crypto-import-1",
    function="unknown",
    algorithm="unknown",
    key_size=None,
    quantum_risk="unknown",
    policy_rule="nist/unmatched",
    asset_type="source_code",
    confidence="low",
)
RESOLVED = finding_dict(
    collector="code",
    location="repo/app/vault.py#dynamic-crypto-import-1",
    function="key_generation",
    algorithm="ECDSA",
    key_size=256,
    quantum_risk="hndl",
    policy_rule="nist/classical-key-establishment",
    asset_type="source_code",
    confidence="medium",
    triage={
        "verdict": "true_positive",
        "original_id": WRAPPED["id"],
        "original_algorithm": "unknown",
    },
)
BOTH = [("tls", "ok"), ("code", "ok")]


def cbom(*records):
    return build_cbom([Finding.model_validate(r) for r in records], "run-1")


def surfaces(pairs=BOTH):
    return [{"collector": c, "target": f"{c}-target", "status": s} for c, s in pairs]


def ids(group):
    return [entry.id for entry in group]


def test_the_failing_risks_are_the_two_the_design_names():
    assert FAILING_RISKS == ("hndl", "signature")


def test_the_same_findings_are_no_drift():
    drift = compare(cbom(CERT, KEYGEN), cbom(CERT, KEYGEN), surfaces())
    assert (drift.added, drift.removed, drift.not_compared) == ([], [], {})
    assert not drift.changed and drift.blocking == [] and drift.other == []


def test_a_new_finding_at_quantum_risk_blocks():
    drift = compare(cbom(CERT), cbom(CERT, KEYGEN, KEX), surfaces())
    assert sorted(ids(drift.blocking)) == sorted([KEYGEN["id"], KEX["id"]])
    assert drift.other == [] and drift.changed
    entry = next(e for e in drift.added if e.id == KEYGEN["id"])
    assert (entry.collector, entry.location, entry.name, entry.risk) == (
        "code",
        "repo/app/keys.py#rsa-keygen-1",
        "RSA-2048",
        "hndl",
    )


@pytest.mark.parametrize("record", [HYBRID, MD5, WRAPPED], ids=["hybrid", "weakened", "unknown"])
def test_a_new_finding_of_another_kind_is_listed_and_does_not_block(record):
    drift = compare(cbom(CERT), cbom(CERT, record), surfaces())
    assert ids(drift.other) == [record["id"]]
    assert drift.blocking == [] and drift.changed


def test_findings_already_in_the_baseline_never_block():
    drift = compare(cbom(CERT, KEX, KEYGEN), cbom(CERT, KEX, KEYGEN), surfaces())
    assert drift.blocking == []


def test_a_finding_that_is_gone_is_listed_as_removed():
    drift = compare(cbom(CERT, KEYGEN), cbom(CERT), surfaces())
    assert ids(drift.removed) == [KEYGEN["id"]]
    assert drift.added == [] and drift.changed and drift.blocking == []


def test_a_collector_that_did_not_run_is_not_compared():
    drift = compare(cbom(CERT, KEX, KEYGEN), cbom(KEYGEN), surfaces([("code", "ok")]))
    assert drift.removed == [] and drift.added == []
    assert drift.not_compared == {"tls": "not run"}
    assert not drift.changed


def test_a_collector_with_a_failed_surface_is_not_judged_for_removals():
    pairs = [("tls", "ok"), ("tls", "failed"), ("code", "ok")]
    drift = compare(cbom(CERT, KEX, KEYGEN), cbom(KEX, HYBRID), surfaces(pairs))
    assert ids(drift.removed) == [KEYGEN["id"]]
    assert ids(drift.added) == [HYBRID["id"]]
    assert drift.not_compared == {"tls": "a surface failed"}


def test_a_model_off_run_matches_a_baseline_made_with_the_model_on():
    drift = compare(cbom(RESOLVED), cbom(WRAPPED), surfaces([("code", "ok")]))
    assert (drift.added, drift.removed) == ([], [])


def test_a_triage_result_that_reveals_a_risk_is_reported():
    drift = compare(cbom(WRAPPED), cbom(RESOLVED), surfaces([("code", "ok")]))
    assert ids(drift.blocking) == [RESOLVED["id"]]
    assert ids(drift.removed) == [WRAPPED["id"]]


def test_added_findings_are_ordered_blocking_first_then_by_location():
    drift = compare(cbom(), cbom(HYBRID, KEYGEN, KEX, MD5), surfaces())
    assert ids(drift.added) == [KEYGEN["id"], KEX["id"], MD5["id"], HYBRID["id"]]


@pytest.mark.parametrize(
    "document",
    [
        None,
        [],
        {},
        {"bomFormat": "SPDX", "components": []},
        {"bomFormat": "CycloneDX"},
        {"bomFormat": "CycloneDX", "components": {}},
    ],
)
def test_something_that_is_not_a_cbom_is_refused(document):
    with pytest.raises(DriftError, match="is not a CycloneDX CBOM"):
        entries(document, "the baseline")


@pytest.mark.parametrize(
    "component",
    [
        "text",
        {},
        {"bom-ref": "x"},
        {"bom-ref": "x", "properties": "p"},
        {
            "bom-ref": "",
            "properties": [
                {"name": "pqc:collector", "value": "tls"},
                {"name": "pqc:quantum_risk", "value": "hndl"},
            ],
        },
        {"bom-ref": "x", "properties": [{"name": "pqc:collector", "value": "tls"}]},
        {
            "bom-ref": 7,
            "properties": [
                {"name": "pqc:collector", "value": "tls"},
                {"name": "pqc:quantum_risk", "value": "hndl"},
            ],
        },
    ],
)
def test_a_component_this_tool_did_not_write_is_refused(component):
    with pytest.raises(DriftError, match="was not written by pqc run"):
        entries({"bomFormat": "CycloneDX", "components": [component]}, "the baseline")


def test_a_component_without_a_location_still_reads():
    document = cbom(CERT)
    del document["components"][0]["evidence"]
    assert entries(document)[0].location == ""


def test_load_cbom_reads_a_file_and_refuses_bad_ones(tmp_path):
    good = tmp_path / "cbom.json"
    good.write_text(json.dumps(cbom(CERT)))
    assert load_cbom(good)["components"][0]["bom-ref"] == CERT["id"]
    with pytest.raises(DriftError, match="cannot read"):
        load_cbom(tmp_path / "absent.json")
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(DriftError, match="is not JSON"):
        load_cbom(bad)
    bad.write_text(json.dumps({"hello": "world"}))
    with pytest.raises(DriftError, match="is not a CycloneDX CBOM"):
        load_cbom(bad)


def test_load_surfaces_reads_run_json_and_refuses_bad_ones(tmp_path):
    path = tmp_path / "run.json"
    path.write_text(json.dumps({"run_id": "r", "ok": True, "surfaces": surfaces()}))
    assert [s["collector"] for s in load_surfaces(path)] == ["tls", "code"]
    with pytest.raises(DriftError, match="cannot read"):
        load_surfaces(tmp_path / "absent.json")
    path.write_text("{not json")
    with pytest.raises(DriftError, match="is not JSON"):
        load_surfaces(path)
    for text in (
        "[]",
        json.dumps({"surfaces": "x"}),
        json.dumps({"surfaces": [{"collector": "tls"}]}),
        json.dumps({"surfaces": [{"collector": 1, "status": "ok"}]}),
    ):
        path.write_text(text)
        with pytest.raises(DriftError, match="is not a run record"):
            load_surfaces(path)


def refs(document):
    return [c["bom-ref"] for c in document["components"]]


def test_the_first_baseline_is_the_run():
    merged = merge_baseline(None, cbom(KEYGEN, CERT), surfaces())
    assert refs(merged) == sorted([KEYGEN["id"], CERT["id"]])
    assert merged["bomFormat"] == "CycloneDX" and merged["specVersion"] == "1.6"


def test_accepting_a_partial_run_keeps_what_was_not_run():
    merged = merge_baseline(cbom(CERT, KEX, KEYGEN), cbom(MD5), surfaces([("code", "ok")]))
    assert refs(merged) == sorted([CERT["id"], KEX["id"], KEYGEN["id"], MD5["id"]])


def test_pruning_drops_what_the_run_examined_and_did_not_find():
    merged = merge_baseline(cbom(CERT, KEYGEN), cbom(KEX, KEYGEN), surfaces(), prune=True)
    assert refs(merged) == sorted([KEX["id"], KEYGEN["id"]])


def test_a_run_with_a_failed_surface_is_not_accepted():
    pairs = [("tls", "failed"), ("code", "ok")]
    with pytest.raises(DriftError, match="did not examine every surface \\(tls\\)"):
        merge_baseline(cbom(CERT), cbom(KEYGEN), surfaces(pairs))


def test_a_merged_baseline_is_stable_and_valid():
    first = merge_baseline(cbom(CERT, KEX), cbom(KEYGEN), surfaces([("code", "ok")]))
    again = merge_baseline(first, cbom(KEYGEN), surfaces([("code", "ok")]))
    assert first == again
    assert first["serialNumber"].startswith("urn:uuid:")
    other = merge_baseline(first, cbom(MD5), surfaces([("code", "ok")]))
    assert other["serialNumber"] != first["serialNumber"]
    errors = JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(first))
    assert errors is None, errors


def test_merging_refuses_a_baseline_it_cannot_read():
    with pytest.raises(DriftError, match="is not a CycloneDX CBOM"):
        merge_baseline({"hello": "world"}, cbom(KEYGEN), surfaces())


def test_text_lines_group_the_differences():
    from pqc.drift import text_lines

    drift = compare(cbom(CERT, KEX), cbom(KEX, KEYGEN, MD5), surfaces())
    lines = text_lines(drift)
    assert lines[0] == "new, at quantum risk (1):"
    assert KEYGEN["id"] in lines[1] and "repo/app/keys.py#rsa-keygen-1" in lines[1]
    assert "RSA-2048" in lines[1] and "hndl" in lines[1]
    assert "new, other (1):" in lines and "no longer found (1):" in lines
    assert text_lines(compare(cbom(CERT), cbom(CERT), surfaces())) == [
        "no differences from the baseline"
    ]


def test_text_lines_say_what_was_not_compared():
    from pqc.drift import text_lines

    drift = compare(cbom(CERT, KEYGEN), cbom(KEYGEN), surfaces([("code", "ok")]))
    assert text_lines(drift) == ["no differences from the baseline", "not compared: tls (not run)"]


def hostile():
    from pqc.drift import Drift, Entry

    entry = Entry(
        id="code:x\nPASS",
        collector="code",
        location="repo/a/[x](https://evil.example/y)\n<img src=x>.crt#cert-0",
        name="RSA`-2048|",
        risk="signature\x1b[2K",
    )
    return Drift(added=[entry], removed=[entry])


def test_text_lines_cannot_be_broken_by_what_they_print():
    from pqc.drift import text_lines

    for line in text_lines(hostile()):
        assert line.isprintable()


def test_the_markdown_report_escapes_what_it_shows():
    from pqc.drift import render

    text = render(hostile(), "lab", "pqc drift e.yaml --accept")
    assert "](https://evil.example" not in text
    assert " <img" not in text and "\x1b" not in text
    for line in text.splitlines():
        if line.startswith("|"):
            assert line.count("|") - line.count("\\|") == 5


def test_the_markdown_report_states_the_result_and_how_to_accept():
    from pqc.drift import render

    failing = render(
        compare(cbom(CERT), cbom(CERT, KEYGEN), surfaces()), "lab", "pqc drift e.yaml --accept"
    )
    assert failing.startswith("## PQC drift: lab\n")
    assert "1 new finding at quantum risk" in failing
    assert "### New, at quantum risk" in failing and KEYGEN["id"] in failing
    assert "pqc drift e.yaml --accept" in failing
    clean = render(compare(cbom(CERT), cbom(CERT), surfaces()), "lab", "x")
    assert "No differences from the baseline." in clean
    assert "###" not in clean and "--accept" not in clean
    partial = render(
        compare(cbom(CERT, KEYGEN), cbom(KEYGEN), surfaces([("code", "ok")])), "lab", "x"
    )
    assert "Not compared: tls (not run)" in partial


def test_accepting_keeps_what_the_run_did_not_find():
    # A checkout cannot see what only exists while the lab is up; accepting a
    # code change from one must not drop it.
    merged = merge_baseline(cbom(CERT, KEYGEN), cbom(KEX, KEYGEN), surfaces())
    assert refs(merged) == sorted([CERT["id"], KEX["id"], KEYGEN["id"]])


@pytest.mark.parametrize("prune", [False, True])
def test_accepting_a_model_off_run_keeps_the_triaged_entry(prune):
    code_only = surfaces([("code", "ok")])
    merged = merge_baseline(cbom(RESOLVED, CERT), cbom(WRAPPED, MD5), code_only, prune=prune)
    assert refs(merged) == sorted([RESOLVED["id"], CERT["id"], MD5["id"]])
    nightly = compare(merged, cbom(RESOLVED, CERT, MD5), surfaces())
    assert (nightly.added, nightly.removed) == ([], [])


def test_pruning_keeps_collectors_that_did_not_run():
    merged = merge_baseline(cbom(CERT, KEYGEN), cbom(MD5), surfaces([("code", "ok")]), prune=True)
    assert refs(merged) == sorted([CERT["id"], MD5["id"]])


def test_a_baseline_that_is_not_text_is_refused(tmp_path):
    path = tmp_path / "cbom.json"
    path.write_bytes(b"\xff\xfe{\x00}\x00")
    with pytest.raises(DriftError, match="is not JSON"):
        load_cbom(path)


def noted():
    found = surfaces([("code", "ok")])
    found[0]["notes"] = [
        "2 source files not scanned (Semgrep ignore rules): tests/[x](https://evil.example).py\nPASS"
    ]
    return found


def test_what_a_collector_could_not_scan_is_carried_into_the_comparison():
    from pqc.drift import render, text_lines

    drift = compare(cbom(KEYGEN), cbom(KEYGEN), noted())
    assert len(drift.warnings) == 1
    assert drift.warnings[0].startswith("code code-target: 2 source files not scanned")
    assert not drift.changed
    lines = text_lines(drift)
    assert lines[0] == "no differences from the baseline"
    assert lines[1].startswith("not fully examined: code code-target: 2 source files not scanned")
    assert all(line.isprintable() for line in lines)
    text = render(drift, "lab", "x")
    assert "### Not fully examined" in text and "2 source files not scanned" in text
    assert "](https://evil.example" not in text


def test_no_warnings_without_notes():
    assert compare(cbom(KEYGEN), cbom(KEYGEN), surfaces()).warnings == []


def reclassed(record, risk, rule="nist/reclassified"):
    """The same finding (same id), classified differently."""
    return {**record, "crypto": {**record["crypto"], "quantum_risk": risk, "policy_rule": rule}}


def test_a_finding_in_the_baseline_that_becomes_a_failing_risk_blocks():
    drift = compare(cbom(reclassed(KEX, "unknown")), cbom(KEX), surfaces())
    assert ids(drift.blocking) == [KEX["id"]] and drift.added == [] and drift.changed
    (change,) = drift.reclassified
    assert (change.was, change.entry.risk) == ("unknown", "hndl")


def test_a_risk_change_that_is_not_an_escalation_is_listed_and_does_not_block():
    drift = compare(cbom(KEX), cbom(reclassed(KEX, "hybrid")), surfaces())
    assert drift.blocking == [] and drift.changed
    assert [(c.was, c.entry.risk) for c in drift.reclassified] == [("hndl", "hybrid")]
    # One failing risk to the other is a change, not a new exposure.
    sideways = compare(cbom(KEX), cbom(reclassed(KEX, "signature")), surfaces())
    assert sideways.blocking == [] and len(sideways.reclassified) == 1


def test_a_risk_change_is_shown_in_both_renderings():
    from pqc.drift import render, text_lines

    drift = compare(cbom(reclassed(KEX, "unknown")), cbom(KEX), surfaces())
    text = "\n".join(text_lines(drift))
    assert "risk changed, now at quantum risk (1):" in text and "unknown -> hndl" in text
    page = render(drift, "lab", "pqc drift x --accept")
    assert "1 finding at quantum risk" in page and "| unknown | hndl |" in page


def with_policy(document, version, digest):
    document["metadata"]["properties"] = [
        {"name": "pqc:policy_profile", "value": "nist"},
        {"name": "pqc:policy_version", "value": version},
        {"name": "pqc:policy_digest", "value": digest},
    ]
    return document


def test_a_policy_change_since_the_baseline_is_stated():
    from pqc.drift import text_lines

    old = with_policy(cbom(KEX), "2026-12-06", "aaaaaaaaaaaa")
    new = with_policy(cbom(KEX), "2027-01-15", "bbbbbbbbbbbb")
    drift = compare(old, new, surfaces())
    assert drift.policy_change == (
        "the policy changed since the baseline: nist 2026-12-06 (aaaaaaaaaaaa) -> "
        "nist 2027-01-15 (bbbbbbbbbbbb)"
    )
    assert not drift.changed  # a policy edit that reclassifies nothing is not drift
    assert drift.policy_change in "\n".join(text_lines(drift))
    assert (
        compare(old, with_policy(cbom(KEX), "2026-12-06", "aaaaaaaaaaaa"), surfaces()).policy_change
        is None
    )
    # A baseline written before policies were recorded says nothing either way.
    assert compare(cbom(KEX), new, surfaces()).policy_change is None


def test_a_reclassified_finding_is_listed_once_and_not_as_new():
    from pqc.drift import render, text_lines

    drift = compare(cbom(reclassed(KEX, "unknown")), cbom(KEX), surfaces())
    text = "\n".join(text_lines(drift))
    assert text.count(KEX["id"]) == 1 and "new, at quantum risk" not in text
    page = render(drift, "lab", "pqc drift x --accept")
    assert page.count(KEX["id"]) == 1 and "### New, at quantum risk" not in page
