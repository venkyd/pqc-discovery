# Remediation patterns

Most findings fall into a few shapes, and each shape has a known way out. A
pattern names the options, the step to take while the full fix is not yet
possible, the usual effort, and how to verify the change with the tool. The
planning skill uses these pattern names, so a plan and this document speak the
same language.

The effort given is the usual case. The report's own "Effort" column comes
from who can change the asset (configuration, own code, a supplier, hardware)
and overrides it for a specific finding.

## Which pattern for which finding

| Finding | Pattern |
| --- | --- |
| `hndl` on a network or directory endpoint | `tls-key-exchange` |
| `signature` on a certificate | `certificate`, or `directory-trust` when clients pin it |
| `hndl` in code (key generation, encryption) | `code-key-generation` |
| `signature` in code (tokens, signing) | `code-signing` |
| `no_pqc_support` | `library-upgrade` |
| `weakened` | `code-key-generation` |
| `pre_standard` | `library-upgrade` |
| `unknown` | `needs-triage` |
| Anything a supplier or a hardware cycle controls | `vendor-controlled` |

## tls-key-exchange: Classical key exchange on an endpoint

**Applies to:** An endpoint whose negotiated key exchange is classical, such as X25519 or a P-256 curve.

**Options:** Enable a hybrid group (X25519MLKEM768) on the server. Move to ML-KEM alone once every client supports it.

**Interim step:** Hybrid is the interim step. It keeps the classical exchange and adds ML-KEM, so a client without PQC support still connects.

**Typical effort:** Low. It is configuration, provided the server's TLS library can do it (OpenSSL 3.5 or later). If it cannot, `library-upgrade` comes first.

**Verify:** Run again. The endpoint's key-exchange finding is `hybrid` and scores zero.

**In the lab:** `localhost:8443` negotiates X25519 and ranks first. `localhost:8444` negotiates X25519MLKEM768 and needs no action.

## certificate: Classical certificate

**Applies to:** An RSA or ECDSA certificate on an endpoint, in a cluster secret, or issued by a cluster issuer.

**Options:** Shorten lifetimes and automate issuance now. Move the issuing CA and the leaf to ML-DSA when the CA and every relying client support it.

**Interim step:** Short-lived classical certificates from an automated issuer. A certificate that expires before the deadline is replaced on schedule, without a project.

**Typical effort:** Medium. The work is the issuance pipeline, not the algorithm.

**Verify:** The `long-lived-classical-certs` query of `pqc graph` returns fewer rows after each rotation.

**In the lab:** The RSA certificates on `localhost:8443`, in the `shop-tls` secret and on the lab CA.

## code-key-generation: Classical key generation or encryption in code

**Applies to:** Code that generates an RSA or elliptic-curve key or encrypts with one, and symmetric keys shorter than 256 bits.

**Options:** Put key generation behind one interface. Re-wrap stored data keys with a hybrid KEM. For a short symmetric key, move to 256 bits.

**Interim step:** A crypto-agile interface: the algorithm is chosen by configuration, so the later change is not a code change.

**Typical effort:** Medium. It is the organisation's own code, and stored data may need re-wrapping.

**Verify:** Run again. The finding is gone, or classified `hybrid`.

**In the lab:** RSA-2048 key generation in `lab/repos/payments` and `lab/repos/legacy`, and the helper in `lab/repos/payments` whose algorithm triage resolves.

## code-signing: Classical signing in code

**Applies to:** Token signing and artefact signing with a classical algorithm, above all where the algorithm is hardcoded.

**Options:** Move signing to ML-DSA when the library and every verifier support it. Shorten key lifetime.

**Interim step:** Short-lived signing keys, with the algorithm read from configuration.

**Typical effort:** Medium. The signer is one change; every verifier is another.

**Verify:** Run again. No hardcoded classical algorithm is reported.

**In the lab:** ES256 signing and a hardcoded RS256 constant in `lab/repos/auth`.

## library-upgrade: A library that cannot do PQC

**Applies to:** A library or toolchain version from before PQC support, which blocks every fix built on it.

**Options:** Upgrade to the first version that supports PQC: OpenSSL 3.5, Go 1.24.

**Interim step:** None. This is the step that unblocks the others, so it goes early in the plan.

**Typical effort:** Low to medium: a rebuild and a regression test.

**Verify:** Run again. The library finding becomes `pqc_ready`.

**In the lab:** The image that carries OpenSSL 1.1.1, and Go 1.22 in `lab/repos/legacy`.

## directory-trust: A certificate that clients pin

**Applies to:** A directory or service certificate that clients hold a copy of, so replacing it breaks them.

**Options:** Find every dependant with `pqc graph ENGAGEMENT depends-on --asset LOCATION`. Rotate with an overlap period. Change clients to trust the issuing CA.

**Interim step:** Trust the issuing CA instead of the leaf certificate. After that, the server can rotate without touching clients.

**Typical effort:** Medium. Every client changes once.

**Verify:** The `depends-on` query returns no pinned copies.

**In the lab:** The directory's certificate and the copy pinned in `lab/repos/directory-client`.

## vendor-controlled: Cryptography a supplier controls

**Applies to:** Any finding whose changeability is vendor or hardware: an appliance, a managed service, a device.

**Options:** Ask for the supplier's PQC roadmap in writing. Add a contract clause at renewal. Record the attestation and its date.

**Interim step:** A compensating control, such as carrying the traffic through an endpoint that negotiates a hybrid group.

**Typical effort:** High. The timeline is someone else's.

**Verify:** The attestation is on file. Run again when the supplier ships.

**In the lab:** Not seeded. The lab has no supplier-controlled asset.

## needs-triage: A hit that could not be classified

**Applies to:** A finding classified `unknown`: the scanner saw cryptography but could not name the algorithm.

**Options:** Run with the model on, so triage reads the code. Or read the code by hand and fix the rule that missed it.

**Interim step:** None.

**Typical effort:** Low.

**Verify:** The finding leaves the report's "Needs triage" section.

**In the lab:** The dynamic import in `lab/repos/payments`, which triage resolves to ECDSA P-256.
