"""Decoy: hashing only, no public-key cryptography. Not RSA."""
import hashlib


def receipt_digest(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()
