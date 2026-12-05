import json

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

from pqc.cbom import build_cbom
from pqc.finding import Finding
from tests.helpers import finding_dict


def findings():
    cert = finding_dict(
        certificate={
            "not_before": "2026-12-05",
            "not_after": "2036-12-02",
            "issuer": "CN=classical.lab",
            "subject": "CN=classical.lab",
        }
    )
    kex = finding_dict(
        location="tls/localhost:8444/key-exchange",
        function="key_exchange",
        algorithm="X25519MLKEM768",
        key_size=None,
        quantum_risk="hybrid",
        policy_rule="nist/hybrid-key-establishment",
        asset_type="tls_endpoint",
    )
    code = finding_dict(
        collector="code",
        location="lab/repos/payments/vault.py#dynamic-crypto-import-1",
        function="unknown",
        algorithm="unknown",
        key_size=None,
        quantum_risk="unknown",
        policy_rule="nist/unmatched",
        asset_type="source_code",
        confidence="low",
    )
    return [Finding.model_validate(f) for f in (cert, kex, code)]


def props(component):
    return {p["name"]: p["value"] for p in component["properties"]}


def test_document_is_valid_cyclonedx_1_6():
    doc = build_cbom(findings(), "run-1")
    errors = JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(doc))
    assert errors is None, str(errors)


def test_empty_run_is_still_a_valid_document():
    doc = build_cbom([], "run-1")
    assert doc["components"] == []
    assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(doc)) is None


def test_header():
    doc = build_cbom(findings(), "run-1")
    assert doc["bomFormat"] == "CycloneDX"
    assert doc["specVersion"] == "1.6"
    assert doc["serialNumber"].startswith("urn:uuid:")
    assert doc["metadata"]["tools"]["components"][0]["name"] == "pqc-discovery"


def test_one_component_per_finding_with_id_as_ref():
    fs = findings()
    doc = build_cbom(fs, "run-1")
    assert [c["bom-ref"] for c in doc["components"]] == [f.id for f in fs]
    assert all(c["type"] == "cryptographic-asset" for c in doc["components"])


def test_certificate_component():
    cert = build_cbom(findings(), "run-1")["components"][0]
    crypto = cert["cryptoProperties"]
    assert crypto["assetType"] == "certificate"
    assert crypto["certificateProperties"] == {
        "subjectName": "CN=classical.lab",
        "issuerName": "CN=classical.lab",
        "notValidBefore": "2026-12-05T00:00:00Z",
        "notValidAfter": "2036-12-02T00:00:00Z",
    }
    assert cert["evidence"]["occurrences"] == [{"location": "tls/localhost:8443/cert/0"}]
    assert props(cert) == {
        "pqc:quantum_risk": "signature",
        "pqc:policy_rule": "nist/classical-signature",
        "pqc:confidence": "high",
        "pqc:collector": "tls",
        "pqc:algorithm": "RSA",
        "pqc:key_size": "2048",
    }


def test_algorithm_components():
    _, kex, code = build_cbom(findings(), "run-1")["components"]
    assert kex["name"] == "X25519MLKEM768"
    assert kex["cryptoProperties"] == {
        "assetType": "algorithm",
        "algorithmProperties": {"primitive": "key-agree"},
    }
    assert "pqc:key_size" not in props(kex)
    assert code["cryptoProperties"]["algorithmProperties"]["primitive"] == "unknown"
    assert props(code)["pqc:quantum_risk"] == "unknown"


def test_same_input_gives_identical_output():
    assert build_cbom(findings(), "run-1") == build_cbom(findings(), "run-1")
    assert (
        build_cbom(findings(), "run-1")["serialNumber"]
        != build_cbom(findings(), "run-2")["serialNumber"]
    )
