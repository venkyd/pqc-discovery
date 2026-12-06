import json
import re
from pathlib import Path

import pytest
from pydantic import ValidationError

from pqc.finding import Finding, stable_id
from tests.helpers import finding_dict


def test_valid_finding_gets_defaults():
    f = Finding.model_validate(finding_dict())
    assert f.schema_version == 2
    assert f.score is None
    assert f.enrichment.owner == "unknown"
    assert f.enrichment.shelf_life_years == "unknown"
    assert f.relations == []
    assert f.certificate is None


def test_stable_id_format_and_determinism():
    a = stable_id("tls", "tls/localhost:8443/cert/0", "signature", "RSA", 2048)
    b = stable_id("tls", "tls/localhost:8443/cert/0", "signature", "RSA", 2048)
    assert a == b
    assert re.fullmatch(r"tls:[0-9a-f]{12}", a)


def test_stable_id_changes_with_each_input():
    base = ("tls", "loc", "signature", "RSA", 2048)
    variants = [
        ("code", "loc", "signature", "RSA", 2048),
        ("tls", "other", "signature", "RSA", 2048),
        ("tls", "loc", "key_exchange", "RSA", 2048),
        ("tls", "loc", "signature", "ECDSA", 2048),
        ("tls", "loc", "signature", "RSA", 4096),
        ("tls", "loc", "signature", "RSA", None),
    ]
    ids = {stable_id(*v).split(":")[1] for v in variants}
    ids.add(stable_id(*base).split(":")[1])
    assert len(ids) == len(variants) + 1


def test_id_does_not_depend_on_run():
    one = Finding.model_validate(finding_dict())
    two = Finding.model_validate(
        finding_dict(run={"id": "run-2", "collected_at": "2027-01-01T00:00:00Z"})
    )
    assert one.id == two.id


def test_id_that_does_not_match_contents_is_rejected():
    with pytest.raises(ValidationError, match="stable id"):
        Finding.model_validate(finding_dict(id="tls:000000000000"))


@pytest.mark.parametrize(
    "overrides",
    [
        {"surprise": 1},
        {"evidence": ""},
        {"confidence": "certain"},
    ],
)
def test_invalid_records_are_rejected(overrides):
    with pytest.raises(ValidationError):
        Finding.model_validate(finding_dict(**overrides))


def test_unknown_quantum_risk_is_rejected():
    with pytest.raises(ValidationError):
        Finding.model_validate(finding_dict(quantum_risk="vulnerable"))


def test_key_material_field_is_rejected():
    record = finding_dict()
    record["crypto"]["private_key"] = "-----BEGIN PRIVATE KEY-----"
    with pytest.raises(ValidationError):
        Finding.model_validate(record)


def test_schema_file_is_current():
    on_disk = json.loads(Path("schema/finding.schema.json").read_text())
    assert on_disk == Finding.model_json_schema()


def library_dict(**overrides):
    base = dict(
        collector="k8s",
        location="image/alpine:3.14/library/libcrypto1.1",
        function="library",
        algorithm="OpenSSL",
        key_size=None,
        quantum_risk="no_pqc_support",
        policy_rule="nist/openssl-pqc-since-3.5",
        asset_type="library",
        library={"name": "OpenSSL", "version": "1.1.1t-r2", "package": "libcrypto1.1"},
    )
    base.update(overrides)
    return finding_dict(**base)


def test_library_finding_is_valid():
    f = Finding.model_validate(library_dict())
    assert f.library.version == "1.1.1t-r2"
    assert f.crypto.quantum_risk == "no_pqc_support"


def test_pqc_ready_is_a_valid_risk():
    Finding.model_validate(library_dict(quantum_risk="pqc_ready"))


def test_library_function_requires_a_library_block():
    with pytest.raises(ValidationError, match="library"):
        Finding.model_validate(library_dict(library=None))


def test_library_block_requires_the_library_function():
    with pytest.raises(ValidationError, match="library"):
        Finding.model_validate(
            finding_dict(library={"name": "OpenSSL", "version": "3.0", "package": "openssl"})
        )


def test_certificate_fingerprint_is_optional():
    cert = {
        "not_before": "2026-01-01",
        "not_after": "2036-01-01",
        "issuer": "CN=a",
        "subject": "CN=a",
    }
    assert (
        Finding.model_validate(finding_dict(certificate=cert)).certificate.fingerprint_sha256
        is None
    )
    with_fp = Finding.model_validate(
        finding_dict(certificate={**cert, "fingerprint_sha256": "ab" * 32})
    )
    assert with_fp.certificate.fingerprint_sha256 == "ab" * 32


@pytest.mark.parametrize("asset_type", ["certificate_config", "issuer"])
def test_new_asset_types(asset_type):
    Finding.model_validate(finding_dict(asset_type=asset_type))


def test_score_detail_is_optional_and_strict():
    assert Finding.model_validate(finding_dict()).score_detail is None
    scored = Finding.model_validate(
        finding_dict(
            score=60.0,
            score_detail={
                "effort": "high",
                "assumed": ["exposure"],
                "factors": {"risk_weight": 60.0},
            },
        )
    )
    assert scored.score_detail.effort == "high"
    with pytest.raises(ValidationError):
        Finding.model_validate(finding_dict(score_detail={"effort": "enormous"}))


def test_triage_block_is_optional_and_strict():
    assert Finding.model_validate(finding_dict()).triage is None
    marked = Finding.model_validate(
        finding_dict(
            triage={
                "verdict": "false_positive",
                "original_id": "code:abc",
                "original_algorithm": "unknown",
            }
        )
    )
    assert marked.triage.verdict == "false_positive"
    with pytest.raises(ValidationError):
        Finding.model_validate(
            finding_dict(
                triage={"verdict": "dismissed", "original_id": "x", "original_algorithm": "y"}
            )
        )
    with pytest.raises(ValidationError):
        Finding.model_validate(
            finding_dict(
                triage={
                    "verdict": "undetermined",
                    "original_id": "x",
                    "original_algorithm": "y",
                    "reason": "free text",
                }
            )
        )
