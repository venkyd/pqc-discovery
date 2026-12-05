"""Certificate parsing shared by every collector that meets a certificate.

Certificates are public. Nothing here reads, returns or logs key material: only
CERTIFICATE blocks are extracted from text, and drafts never contain PEM.
"""
from __future__ import annotations

import re
from typing import Optional

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa

_PEM_CERTIFICATE = re.compile(
    r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S
)


def pem_certificates(text: str) -> list[str]:
    return _PEM_CERTIFICATE.findall(text)


def public_key_algorithm(cert: x509.Certificate) -> tuple[str, Optional[int]]:
    try:
        key = cert.public_key()
    except (UnsupportedAlgorithm, ValueError):
        return "unknown", None
    if isinstance(key, rsa.RSAPublicKey):
        return "RSA", key.key_size
    if isinstance(key, ec.EllipticCurvePublicKey):
        return "ECDSA", key.curve.key_size
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519", None
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448", None
    return "unknown", None


def certificate_draft(
    pem: str,
    *,
    location: str,
    name: str,
    environment: str,
    described_as: str,
    protocol: Optional[str] = None,
) -> dict:
    asset = {
        "type": "tls_certificate", "name": name,
        "environment": environment, "location": location,
    }
    crypto: dict = {"function": "signature", "algorithm": "unknown"}
    if protocol:
        crypto["protocol"] = protocol
    try:
        cert = x509.load_pem_x509_certificate(pem.encode())
    except ValueError:
        return {
            "asset": asset,
            "crypto": crypto,
            "evidence": f"certificate {described_as} could not be parsed",
            "confidence": "low",
        }
    algorithm, key_size = public_key_algorithm(cert)
    subject = cert.subject.rfc4514_string()
    not_after = cert.not_valid_after_utc.date().isoformat()
    asset["name"] = subject or name
    crypto["algorithm"] = algorithm
    crypto["key_size"] = key_size
    return {
        "asset": asset,
        "crypto": crypto,
        "certificate": {
            "not_before": cert.not_valid_before_utc.date().isoformat(),
            "not_after": not_after,
            "issuer": cert.issuer.rfc4514_string(),
            "subject": subject,
            "fingerprint_sha256": cert.fingerprint(hashes.SHA256()).hex(),
        },
        "evidence": f"certificate {described_as}, not_after {not_after}",
        "confidence": "high" if algorithm != "unknown" else "low",
    }
