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
