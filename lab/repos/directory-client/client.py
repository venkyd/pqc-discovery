"""Binds to the lab directory over LDAPS, trusting only the pinned server certificate."""
import ssl

LDAP_URL = "ldaps://localhost:1636"
PINNED_CERT = "trust/directory.pem"


def tls_context() -> ssl.SSLContext:
    context = ssl.create_default_context(cafile=PINNED_CERT)
    context.check_hostname = False
    return context
