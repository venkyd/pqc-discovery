"""TLS collector: one handshake per endpoint with `openssl s_client`.

Records the negotiated key-exchange group and the public-key algorithm of each
certificate presented. Certificates are public; no key material is read.
"""
from __future__ import annotations

import os
import re
import subprocess
from typing import Iterable, Optional

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa

from pqc.collectors.base import CollectorError, register
from pqc.engagement import Engagement

MIN_OPENSSL = (3, 5)
# Hybrid first, so a server that supports it negotiates it; then the classical
# groups in common use, so a classical-only server still completes a handshake
# and is reported with the group it really uses. "?" marks groups this OpenSSL
# build may not know, which it then skips.
OFFERED_GROUPS = (
    "X25519MLKEM768:?SecP256r1MLKEM768:?SecP384r1MLKEM1024:"
    "X25519:secp256r1:secp384r1:secp521r1:?X448:"
    "ffdhe2048:ffdhe3072:?ffdhe4096"
)
_FAILURE = re.compile(r":error:|errno|alert", re.I)
_CANDIDATES = [
    "openssl",
    "/opt/homebrew/opt/openssl@3/bin/openssl",
    "/usr/local/opt/openssl@3/bin/openssl",
]

_VERSION = re.compile(r"^OpenSSL (\d+)\.(\d+)")
_NEW = re.compile(r"^New, (TLSv[\d.]+|SSLv3), Cipher is (\S+)", re.M)
_GROUP = re.compile(r"^Negotiated TLS1\.3 group: (\S+)", re.M)
_TEMP_KEY = re.compile(r"^(?:Server|Peer) Temp Key: (.+)$", re.M)
_PEM = re.compile(
    r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S
)


def parse_version(text: str) -> Optional[tuple[int, int]]:
    match = _VERSION.match(text.strip())
    return (int(match.group(1)), int(match.group(2))) if match else None


def _version_of(binary: str) -> Optional[tuple[int, int]]:
    try:
        done = subprocess.run(
            [binary, "version"], capture_output=True, text=True, timeout=10
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return parse_version(done.stdout)


def find_openssl() -> str:
    need = ".".join(str(n) for n in MIN_OPENSSL)
    override = os.environ.get("PQC_OPENSSL")
    if override:
        version = _version_of(override)
        if version is None or version < MIN_OPENSSL:
            raise CollectorError(
                f"PQC_OPENSSL={override} is not OpenSSL {need} or later"
            )
        return override
    for binary in _CANDIDATES:
        version = _version_of(binary)
        if version is not None and version >= MIN_OPENSSL:
            return binary
    raise CollectorError(
        f"no OpenSSL {need} or later found (needed to see hybrid key exchange); "
        "install it and set PQC_OPENSSL to the binary"
    )


def probe(binary: str, target: str, timeout: int = 10) -> str:
    host = target.rsplit(":", 1)[0]
    try:
        done = subprocess.run(
            [
                binary, "s_client",
                "-connect", target,
                "-servername", host,
                "-groups", OFFERED_GROUPS,
                "-showcerts",
            ],
            input="",
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        raise CollectorError(f"handshake with {target} timed out after {timeout}s") from None
    except OSError as exc:
        raise CollectorError(f"could not run {binary}: {exc}") from exc
    return done.stdout + "\n" + done.stderr


def _key_exchange(text: str, protocol: str, cipher: str) -> tuple[str, str]:
    """Returns (algorithm, confidence)."""
    group = _GROUP.search(text)
    if group:
        return group.group(1), "high"
    # Classical groups are reported as "Server Temp Key" (OpenSSL up to 3.5)
    # or "Peer Temp Key" (3.6), in TLS 1.2 and 1.3 alike.
    temp = _TEMP_KEY.search(text)
    if temp:
        parts = [p.strip() for p in temp.group(1).split(",")]
        if parts[0] == "ECDH" and len(parts) > 1:
            return parts[1], "high"
        return parts[0], "high"
    if protocol == "TLS 1.3":
        return "unknown", "low"
    return "RSA", "medium"  # TLS 1.2 or earlier with no ephemeral key: RSA key transport


def _public_key(cert: x509.Certificate) -> tuple[str, Optional[int]]:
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


def _certificate_draft(pem: str, target: str, index: int, protocol: str) -> dict:
    location = f"tls/{target}/cert/{index}"
    try:
        cert = x509.load_pem_x509_certificate(pem.encode())
    except ValueError:
        return {
            "asset": {
                "type": "tls_certificate", "name": target,
                "environment": "network", "location": location,
            },
            "crypto": {"function": "signature", "algorithm": "unknown", "protocol": protocol},
            "evidence": f"certificate {index} presented by {target} could not be parsed",
            "confidence": "low",
        }
    algorithm, key_size = _public_key(cert)
    subject = cert.subject.rfc4514_string()
    not_after = cert.not_valid_after_utc.date().isoformat()
    return {
        "asset": {
            "type": "tls_certificate", "name": subject or target,
            "environment": "network", "location": location,
        },
        "crypto": {
            "function": "signature", "algorithm": algorithm,
            "key_size": key_size, "protocol": protocol,
        },
        "certificate": {
            "not_before": cert.not_valid_before_utc.date().isoformat(),
            "not_after": not_after,
            "issuer": cert.issuer.rfc4514_string(),
            "subject": subject,
        },
        "evidence": f"certificate {index} presented by {target}, not_after {not_after}",
        "confidence": "high" if algorithm != "unknown" else "low",
    }


def parse_handshake(text: str, target: str) -> list[dict]:
    new = _NEW.search(text)
    if not new:
        lines = [line for line in text.strip().splitlines() if line.strip()]
        errors = [line for line in lines if _FAILURE.search(line)]
        reason = (errors or lines or ["no output"])[0 if errors else -1][:200]
        raise CollectorError(f"TLS handshake with {target} did not complete: {reason}")
    protocol = new.group(1).replace("TLSv", "TLS ").replace("SSLv", "SSL ")
    cipher = new.group(2)
    algorithm, confidence = _key_exchange(text, protocol, cipher)
    drafts = [
        {
            "asset": {
                "type": "tls_endpoint", "name": target,
                "environment": "network", "location": f"tls/{target}/key-exchange",
            },
            "crypto": {
                "function": "key_exchange", "algorithm": algorithm,
                "key_size": None, "protocol": protocol,
            },
            "evidence": f"negotiated key exchange {algorithm} with cipher {cipher} over {protocol}",
            "confidence": confidence,
        }
    ]
    for index, pem in enumerate(_PEM.findall(text)):
        drafts.append(_certificate_draft(pem, target, index, protocol))
    return drafts


class TlsCollector:
    name = "tls"
    scope_kind = "tls"

    def collect(self, targets: list, engagement: Engagement) -> Iterable[dict]:
        for target in targets:
            engagement.require_in_scope("tls", target)
        binary = find_openssl()
        for target in targets:
            yield from parse_handshake(probe(binary, str(target)), str(target))


register(TlsCollector())
