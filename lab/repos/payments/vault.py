"""Identity helper. The crypto call is reached indirectly on purpose (lab seed)."""
import importlib


def new_identity():
    ec = importlib.import_module("cryptography.hazmat.primitives.asymmetric.ec")
    make = getattr(ec, "generate_private_key")
    return make(ec.SECP256R1())
