"""CycloneDX 1.6 cryptographic bill of materials, generated from findings."""

from __future__ import annotations

import uuid

from pqc import __version__
from pqc.finding import Finding

_NAMESPACE = uuid.UUID("6f1d2a9e-5c1b-4c7e-9a43-0d5f6f0b7c11")
_PRIMITIVE = {
    "signature": "signature",
    "key_exchange": "key-agree",
    "encryption": "pke",
    "symmetric": "block-cipher",
    "hash": "hash",
    "key_generation": "other",
    "unknown": "unknown",
}


def _name(finding: Finding) -> str:
    crypto = finding.crypto
    return f"{crypto.algorithm}-{crypto.key_size}" if crypto.key_size else crypto.algorithm


def _properties(finding: Finding) -> list[dict]:
    crypto = finding.crypto
    values = {
        "pqc:quantum_risk": crypto.quantum_risk,
        "pqc:policy_rule": crypto.policy_rule,
        "pqc:confidence": finding.confidence,
        "pqc:collector": finding.collector,
        "pqc:algorithm": crypto.algorithm,
    }
    if crypto.key_size:
        values["pqc:key_size"] = str(crypto.key_size)
    if finding.library:
        values["pqc:library"] = finding.library.name
    if finding.triage and finding.triage.original_id != finding.id:
        values["pqc:original_id"] = finding.triage.original_id
    return [{"name": name, "value": value} for name, value in values.items()]


def _crypto_properties(finding: Finding) -> dict:
    cert = finding.certificate
    if cert:
        return {
            "assetType": "certificate",
            "certificateProperties": {
                "subjectName": cert.subject,
                "issuerName": cert.issuer,
                "notValidBefore": f"{cert.not_before}T00:00:00Z",
                "notValidAfter": f"{cert.not_after}T00:00:00Z",
            },
        }
    return {
        "assetType": "algorithm",
        "algorithmProperties": {"primitive": _PRIMITIVE[finding.crypto.function]},
    }


def _component(finding: Finding) -> dict:
    common = {
        "bom-ref": finding.id,
        "evidence": {"occurrences": [{"location": finding.asset.location}]},
        "properties": _properties(finding),
    }
    if finding.library:
        return {
            "type": "library",
            "name": finding.library.package,
            "version": finding.library.version,
            **common,
        }
    return {
        "type": "cryptographic-asset",
        "name": _name(finding),
        "cryptoProperties": _crypto_properties(finding),
        **common,
    }


def build_cbom(findings: list[Finding], run_id: str, policy: dict | None = None) -> dict:
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid5(_NAMESPACE, run_id)}",
        "version": 1,
        "metadata": {
            "tools": {
                "components": [
                    {"type": "application", "name": "pqc-discovery", "version": __version__}
                ]
            }
        },
        "components": [_component(f) for f in findings],
    }
    if policy:
        # So a baseline remembers which policy classified it.
        document["metadata"]["properties"] = [
            {"name": f"pqc:policy_{key}", "value": str(policy[key])}
            for key in ("profile", "version", "digest")
            if policy.get(key)
        ]
    return document
