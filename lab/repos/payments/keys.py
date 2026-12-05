"""Signing keys for payment receipts."""
from cryptography.hazmat.primitives.asymmetric import rsa


def generate_receipt_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)
