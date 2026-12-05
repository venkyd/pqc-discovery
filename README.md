# pqc-discovery

Finds quantum-vulnerable cryptography across an estate and turns it into an
evidence-backed inventory. Built as a reference implementation on a synthetic
lab, and structured so the same engine runs against a client estate described
by one engagement file.

Design: `docs/superpowers/specs/2026-12-05-pqc-discovery-accelerator-design.md`

## Status

Step 3 of 6: collectors for code, TLS endpoints, LDAP and Kubernetes; a
CycloneDX CBOM; a queryable graph; deterministic scoring; three guarded model
skills (triage, enrich, report); a ranked report with issue drafts. The CI
drift check and the migration blueprint follow.

## Requirements

- Python 3.11+ and [uv](https://docs.astral.sh/uv/)
- Docker with Compose (either the `docker compose` plugin or standalone `docker-compose`), with about 1 GB of memory free for the lab
- `kubectl`
- OpenSSL 3.5 or later on the host (needed to see hybrid key exchange). The
  macOS system `openssl` is LibreSSL and will not work: `brew install openssl@3`
  and, if it is not found automatically, set `PQC_OPENSSL` to the binary.
- Syft is used for image contents. If the `syft` binary is not installed, the
  collector runs the pinned `anchore/syft` container instead.
- For the model steps: the Claude Agent SDK (`uv sync` installs it) and a
  logged-in `claude` CLI. Without them, or with `--no-model`, the run still
  produces scores, the ranked report and issue drafts.

## Quickstart

```bash
uv sync
lab/up.sh
uv run pqc run engagements/lab/engagement.yaml
uv run pqc eval engagements/lab/engagement.yaml
uv run pqc graph engagements/lab/engagement.yaml
uv run pqc graph engagements/lab/engagement.yaml depends-on --asset ldap/localhost:1636/cert/0
lab/down.sh
```

Outputs land in `engagements/lab/out/` (git-ignored):

| File | Contents |
| --- | --- |
| `findings.json` | Every finding, validated against `schema/finding.schema.json` |
| `cbom.json` | CycloneDX 1.6 cryptographic bill of materials |
| `run.json` | Which surfaces were examined and which failed |
| `graph.db` | SQLite graph of assets, findings and their relations |
| `report.md` | Ranked backlog, coverage, assumptions; model-written summary when the model is on |
| `issues/` | Draft issues for the top items, labelled `needs-review`. Nothing is created on GitHub. |
| `agent_log.jsonl` | Every model call: prompt, each file read with its allow/deny decision, result, cost |

`pqc run` exits 0 when every surface was examined, 1 when any failed (outputs
are still written), and 2 on a configuration error.

## What the lab contains

| Target | Seeded cryptography |
| --- | --- |
| `lab/repos/payments` (Python) | RSA-2048 key generation; a helper that loads its crypto library dynamically |
| `lab/repos/auth` (JavaScript) | ES256 JWT signing; a hardcoded RS256 constant |
| `lab/repos/legacy` (Go) | RSA-2048 key generation; Go 1.22, which has no PQC in its standard library |
| `lab/repos/directory-client` (Python) | A pinned copy of the directory's RSA certificate |
| `localhost:8443` | Classical key exchange (X25519), RSA-2048 certificate |
| `localhost:8444` | Hybrid key exchange (X25519MLKEM768), ECDSA P-256 certificate |
| `localhost:1636`, `localhost:1389` | LDAP directory over LDAPS and StartTLS, RSA-2048 certificate |
| Kubernetes (`pqc-lab`) | RSA ingress certificate and CA, a cert-manager issuer and certificate request, the RSA service-account signing key, an image carrying OpenSSL 1.1.1 |

The expected results are in `evals/ground_truth.yaml`.

## Scoring and the model

Scores come from `policy/nist.yaml` and nothing else: risk category, exposure,
and either the data's shelf life (key exchange) or the certificate's lifetime
(signatures). Unknown inputs take the policy's conservative default and are
listed as assumed.

Three skills in `skills/` use a model where judgment over unstructured content
is needed. Code checks everything they return.

| Skill | Does | Cannot |
| --- | --- | --- |
| `pqc-triage` | Reads code around low-confidence hits; names the algorithm | Remove a finding, set a risk category, add free text |
| `pqc-enrich` | Finds owner, data class, shelf life per repo, citing a file | Fill a field without a file that exists in the repo |
| `pqc-report` | Writes the summary over the ranked data | Change a rank or score; cite a finding that is not in the run |

Each skill session can read files only inside the one repo it was given and
has no connectors, network or write tools. `model_mode: off` in the engagement
file, or `pqc run --no-model`, skips all three. The lab engagement caps a run
at `model_budget_usd: 1.0`; a lab run costs a few cents.

```bash
uv run pytest -m model     # skill evals against a real model
```

## Graph queries

`pqc graph <engagement.yaml>` lists the saved queries:

| Query | Answers |
| --- | --- |
| `internet-classical-kex` | Which internet-exposed endpoints still use classical key exchange? |
| `long-lived-classical-certs` | Which RSA or ECDSA certificates outlive 2030? |
| `depends-on --asset LOCATION` | What breaks or needs changing if this asset changes? |
| `owners-by-risk` | Who owns the most findings at risk? |

Exposure is declared in the engagement file, because a probe cannot tell
whether an endpoint faces the internet.

## Safety

- Collectors only examine targets listed in the engagement file's `scope`.
- Collectors record metadata (algorithm, key size, location), never key material.
- Lab keys and certificates are generated inside the containers at startup.
- Only point this at systems you are authorised to examine.
- The Kubernetes collector uses the kubeconfig, context and namespaces named in
  the engagement file, never your current context, and issues read verbs only.
- The lab's collector credential is a read-only service account. The cluster
  admin credential never leaves the lab containers.
- cert-manager's resource definitions are vendored at a pinned version
  (`lab/k8s/vendor/`, Apache-2.0); nothing is downloaded and applied at lab start.
- Scanned files are treated as untrusted input to the model. A skill's only
  effect is a structured result that code validates; an invalid result leaves
  the findings unchanged.
- With the model on, repo contents the skills read and finding metadata are
  sent to the model provider. Use `model_mode: off` where that is not allowed.

## Tests

```bash
uv run pytest            # unit tests, including real Semgrep runs
uv run pytest -m lab     # end to end, needs lab/up.sh
uv run pytest -m model   # skill evals, call a real model
```
