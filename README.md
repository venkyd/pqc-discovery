# pqc-discovery

Finds quantum-vulnerable cryptography across an estate and turns it into an
evidence-backed inventory. Built as a reference implementation on a synthetic
lab, and structured so the same engine runs against a client estate described
by one engagement file.

Design: `docs/superpowers/specs/2026-12-05-pqc-discovery-accelerator-design.md`

## Status

Step 1 of 6: finding contract, policy classification, code and TLS collectors,
CycloneDX CBOM, eval against seeded ground truth. Kubernetes, LDAP, the graph,
scoring, agent skills, CI drift check and the migration blueprint follow.

## Requirements

- Python 3.11+ and [uv](https://docs.astral.sh/uv/)
- Docker with Compose (either the `docker compose` plugin or standalone `docker-compose`)
- OpenSSL 3.5 or later on the host (needed to see hybrid key exchange). The
  macOS system `openssl` is LibreSSL and will not work: `brew install openssl@3`
  and, if it is not found automatically, set `PQC_OPENSSL` to the binary.

## Quickstart

```bash
uv sync
lab/up.sh
uv run pqc run engagements/lab/engagement.yaml
uv run pqc eval engagements/lab/engagement.yaml
lab/down.sh
```

Outputs land in `engagements/lab/out/` (git-ignored):

| File | Contents |
| --- | --- |
| `findings.json` | Every finding, validated against `schema/finding.schema.json` |
| `cbom.json` | CycloneDX 1.6 cryptographic bill of materials |
| `run.json` | Which surfaces were examined and which failed |

`pqc run` exits 0 when every surface was examined, 1 when any failed (outputs
are still written), and 2 on a configuration error.

## What the lab contains

| Target | Seeded cryptography |
| --- | --- |
| `lab/repos/payments` (Python) | RSA-2048 key generation; a helper that loads its crypto library dynamically |
| `lab/repos/auth` (JavaScript) | ES256 JWT signing; a hardcoded RS256 constant |
| `lab/repos/legacy` (Go) | RSA-2048 key generation |
| `localhost:8443` | Classical key exchange (X25519), RSA-2048 certificate |
| `localhost:8444` | Hybrid key exchange (X25519MLKEM768), ECDSA P-256 certificate |

The expected results are in `evals/ground_truth.yaml`.

## Safety

- Collectors only examine targets listed in the engagement file's `scope`.
- Collectors record metadata (algorithm, key size, location), never key material.
- Lab keys and certificates are generated inside the containers at startup.
- Only point this at systems you are authorised to examine.

## Tests

```bash
uv run pytest            # unit tests, including real Semgrep runs
uv run pytest -m lab     # end to end, needs lab/up.sh
```
