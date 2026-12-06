"""LDAP collector: the TLS in front of a directory.

Tries LDAPS (TLS from the first byte), then StartTLS on a plain LDAP port. It
performs a handshake only; it never binds to or queries the directory.
"""

from __future__ import annotations

from collections.abc import Iterable

from pqc.collectors import tls
from pqc.collectors.base import CollectorError, register
from pqc.engagement import Engagement


class LdapCollector:
    name = "ldap"
    scope_kind = "ldap"

    def collect(self, targets: list, engagement: Engagement) -> Iterable[dict]:
        for target in targets:
            engagement.require_in_scope("ldap", target)
        binary = tls.find_openssl()
        for target in targets:
            target = str(target)
            mode = "LDAPS"
            try:
                text = tls.probe(binary, target)
            except CollectorError:
                text = ""  # a plain LDAP port may not answer a TLS hello at all
            if not tls.handshake_completed(text):
                mode = "StartTLS"
                text = tls.probe(binary, target, starttls="ldap")
            if not tls.handshake_completed(text):
                raise CollectorError(
                    f"{target} did not complete a TLS handshake as LDAPS or with StartTLS"
                )
            for draft in tls.parse_handshake(text, target, prefix="ldap", environment="directory"):
                draft["evidence"] = f"{draft['evidence']} ({mode})"
                yield draft


register(LdapCollector())
