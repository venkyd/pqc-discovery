from pqc.finding import stable_id


def finding_dict(
    collector="tls",
    location="tls/localhost:8443/cert/0",
    function="signature",
    algorithm="RSA",
    key_size=2048,
    quantum_risk="signature",
    policy_rule="nist/classical-signature",
    asset_type="tls_certificate",
    confidence="high",
    **overrides,
):
    record = {
        "id": stable_id(collector, location, function, algorithm, key_size),
        "run": {"id": "run-1", "collected_at": "2026-12-05T10:00:00Z"},
        "collector": collector,
        "asset": {
            "type": asset_type,
            "name": "sample",
            "environment": "network",
            "location": location,
        },
        "crypto": {
            "function": function,
            "algorithm": algorithm,
            "key_size": key_size,
            "quantum_risk": quantum_risk,
            "policy_rule": policy_rule,
        },
        "evidence": "sample evidence",
        "confidence": confidence,
    }
    record.update(overrides)
    return record
