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


def make_cert_pem(kind="rsa", cn="unit.test", days=3650):
    """A throwaway self-signed certificate, PEM encoded. The key is discarded."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.x509.oid import NameOID

    key = (
        rsa.generate_private_key(public_exponent=65537, key_size=2048)
        if kind == "rsa"
        else ec.generate_private_key(ec.SECP256R1())
    )
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=days))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()
