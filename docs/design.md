# PQC Discovery Accelerator: Design

Dec 5, 2026. This is the design the project was built from. The README describes what exists now, including the lab's contents and the steps added since.

## Purpose

Build a reference implementation of post-quantum cryptography (PQC) discovery, proven on a synthetic lab, and package it so AI consulting and forward-deployed engineering (FDE) teams can reuse it on client engagements of any size.

**Who it is for.** A consultant or FDE who has to answer, for a client: what quantum-vulnerable cryptography do we have, what matters most, and what do we do about it.

**Success looks like.**

- One command against the lab produces a CBOM, a queryable graph, a ranked evidence-backed backlog and a report (the original PoC goal).
- A pull request that adds quantum-vulnerable cryptography fails a check.
- A new engagement can be set up from a single engagement file, without changing engine code.
- A new environment can be covered by adding one collector, without touching anything downstream.
- The method (phases, tiers, remediation patterns) is written down well enough to run without the author.

**Not goals.**

- Automated remediation or key rotation.
- Running against any real system from this repo's CI. Real estates are reached only through an engagement with signed-off scope (see Engagements).
- A UI beyond markdown reports.

## Three layers

| Layer | Contents | Nature |
| --- | --- | --- |
| Engine | Lab, collectors, schema, policy, graph, scoring, CBOM, drift check | Plain Python, deterministic |
| Skills | Judgment steps and consultant workflows, shipped as a Claude Code plugin | Model-driven, guarded |
| Blueprint | Playbook, size tiers, remediation patterns, adoption guide | Documents |

The split of responsibilities is the design. Anything that produces a number or a pass/fail is code. The model is used only where judgment over unstructured context is needed, and its output is always validated by code.

### Model-off workflow

![The customer runner collects evidence and ranks findings. A security or PKI lead chooses a migration, and the service owner tests the change and reruns the same scope.](assets/pqc-discovery-architecture.png)

## Engagements

An engagement is one client estate, described by one file. The lab is the first engagement.

```yaml
# engagements/lab/engagement.yaml
name: lab
tier: small              # small | medium | large, selects blueprint defaults
policy_profile: nist     # nist | cnsa2
model_mode: on           # on | off
scope:
  repos: [lab/repos/payments, lab/repos/auth, lab/repos/legacy]
  tls: ["localhost:8443", "localhost:8444"]
  kubernetes: [{context: kind-pqc-lab}]
  ldap: ["localhost:1636"]
collectors: [code, tls, k8s, ldap]
```

Rules:

- **Scope is enforced in code.** A collector refuses any target not listed in the engagement's `scope`. There is no flag to bypass this.
- **`model_mode: off` must still produce a useful result.** Enrichment fields become `unknown`, triage is skipped and low-confidence hits stay flagged, and the report is the code-built skeleton without narrative. This is for clients who do not allow estate metadata to be sent to a model.
- **Outputs live in `engagements/<name>/out/`,** which is git-ignored. Collectors emit metadata only (algorithm, key size, location), never key material.
- **The tier sets defaults only:** which collectors are enabled, how much of the playbook applies, and report depth. It never changes scoring.

## Repo layout

```
pqc-discovery/
  README.md
  docs/design.md              this document
  pqc/                        the engine (Python package)
    cli.py                    pqc run | eval | drift | graph
    engagement.py             load and validate engagement.yaml, scope checks
    finding.py                finding model, stable id, schema validation
    collectors/
      base.py                 collector interface and registry
      code.py  tls.py  k8s.py  ldap.py  cloud.py
    policy.py                 classify algorithm into quantum risk
    scoring.py
    graph.py                  SQLite loader and saved queries
    cbom.py                   CycloneDX output
    drift.py
    report.py                 code-built report skeleton, citation validator
    agents.py                 runs skills headless, validates their output
  schema/finding.schema.json
  policy/nist.yaml  policy/cnsa2.yaml
  rules/                      Semgrep rules per language
  lab/                        docker-compose, cluster config, sample repos, seed script
  engagements/lab/            engagement.yaml, baseline/cbom.json
  evals/ground_truth.yaml
  skills/                     Claude Code plugin (see Skills)
  blueprint/                  playbook documents
  tests/
  .github/workflows/discover.yml
```

## Finding schema (version 2)

Changes from the original spec are marked.

```json
{
  "schema_version": 2,
  "id": "k8s:3f9a1c0b72de",
  "run": {"id": "2026-12-05T10:00:00Z-lab", "collected_at": "2026-12-05T10:00:04Z"},
  "collector": "k8s",
  "asset": {
    "type": "tls_certificate",
    "name": "shop-ingress",
    "environment": "kubernetes",
    "location": "cluster/lab/ns/shop/secret/shop-tls"
  },
  "crypto": {
    "function": "signature",
    "algorithm": "RSA",
    "key_size": 2048,
    "protocol": "TLS 1.3",
    "quantum_risk": "signature",
    "policy_rule": "nist/classical-signature"
  },
  "certificate": {"not_before": "2026-03-01", "not_after": "2031-03-01", "issuer": "lab-ca", "subject": "shop.lab"},
  "relations": [{"type": "depends_on", "target": "cluster/lab/ns/cert-manager/issuer/lab-ca"}],
  "evidence": "certificate metadata read from secret shop-tls",
  "confidence": "high",
  "enrichment": {
    "owner": "team-shop",
    "data_class": "customer",
    "shelf_life_years": 10,
    "exposure": "internet",
    "changeability": "own",
    "sources": ["CODEOWNERS", "namespace labels"]
  },
  "score": null
}
```

- **Stable id (new).** `<collector>:` plus the first 12 hex characters of SHA-256 over `collector | asset.location | crypto.function | crypto.algorithm | key_size`. The same asset yields the same id on every run, which is what the drift check and the baseline depend on.
- **`quantum_risk` replaces `quantum_vulnerable` (changed).** Values:
  - `hndl`: classical public-key key exchange or encryption, exposed to harvest-now-decrypt-later
  - `signature`: classical signature
  - `weakened`: broken ciphers or short hashes
  - `adequate`: AES at any key size under the NIST profile; scores zero
  - `hybrid`: classical combined with PQC
  - `pqc`: PQC only
  - `unknown`: could not be determined
- **`policy_rule` (new).** The rule in the active policy profile that produced `quantum_risk`, so every classification is traceable.
- **`certificate` (new, optional).** Structured dates and names, needed by the expiry query.
- **`relations` (new, optional).** Edges to other assets by `asset.location`, needed by the dependency query.
- **`run` (new).** Run id and collection time. Not part of the stable id.
- **`enrichment`.** Every field may be `unknown`. Collectors may fill `exposure` when it is observable; the rest comes from the enrich skill.

One asset can produce several findings. A TLS endpoint yields one for its key exchange and one per certificate in its chain.

## Collectors

Interface, in `pqc/collectors/base.py`:

```python
class Collector(Protocol):
    name: str

    def collect(self, targets: list, engagement: Engagement) -> Iterable[Finding]: ...
```

Collectors register by name. The engine validates every emitted finding against the schema and drops, with a logged error, any that fail. A collector that crashes fails its own surface only; the run continues and the report states which surfaces are missing.

| Collector | Approach | Tooling to validate in step 1 or 2 |
| --- | --- | --- |
| code | Pattern rules per language plus dependency manifests. Indirect or wrapped calls are emitted at `confidence: low` for triage. | Semgrep with custom rules |
| tls | Handshake per endpoint, record negotiated group and certificate chain | sslyze or testssl.sh; fallback `openssl s_client` from OpenSSL 3.5+ |
| k8s | Read-only API: TLS secrets, issuers, service-account signing key via the cluster's public JWKS endpoint, SBOM per image | Kubernetes Python client, Syft |
| ldap | LDAPS and StartTLS handshake; the client app's pinned trust store emits a `depends_on` relation | `openssl s_client` |
| cloud (stretch) | Read-only key and TLS-policy inventory | AWS APIs |

**Known risk: hybrid detection.** The negative-case endpoint offers X25519MLKEM768. The probe must itself offer that group to see it negotiated. Step 1 starts by confirming which tool reports it correctly; the fallback is a recent OpenSSL client.

## Policy and scoring

Policy profiles are YAML. Each maps algorithms and parameters to a `quantum_risk` and carries the scoring weights. `nist.yaml` is anchored to FIPS 203, 204 and 205 and the NIST IR 8547 transition dates (deprecate 2030, disallow 2035). `cnsa2.yaml` applies the stricter CNSA 2.0 requirements.

Scoring is plain code and never uses the model.

- **Priority** combines risk category, data shelf life and exposure. `hndl` ranks highest because the exposure exists today. `signature` ranks by how long the key or certificate lives, using `certificate.not_after` where present. `hybrid` and `pqc` score zero.
- **Effort** is a separate axis derived from `changeability` (own code, configuration, vendor, hardware), so the backlog reads as priority against effort.
- **Unknown enrichment** uses the conservative default set in the policy file and marks the finding `assumed`, so the report can say which rankings rest on assumptions.
- The same inputs give the same scores on every run. A test asserts this.

## Graph

SQLite, embedded, built fresh from `findings.json` on each run. Tables for assets, findings and edges; dependency traversal uses recursive queries. Saved queries, run with `pqc graph <name>`:

- Internet-exposed assets whose key exchange is classical only
- Certificates that expire after 2030 and are signed with RSA or ECDSA
- Everything that depends on a given asset (demonstrated on the directory's LDAPS certificate)
- Owners ranked by number of high-priority findings

## CBOM and drift

`cbom.json` is generated from findings in CycloneDX format using its cryptographic asset type.

Drift:

- The baseline is `engagements/<name>/baseline/cbom.json`, committed to the repo.
- **Pull-request check, deterministic only.** It runs the collectors that work from the checkout (code, plus certificates and manifests in the repo) and fails if any finding with `quantum_risk` of `hndl` or `signature` has an id that is not in the baseline. No model calls and no secrets, so it works on fork pull requests.
- Existing findings in the baseline do not fail the check. Accepting a new one means updating the baseline in the same pull request, which makes the acceptance visible in review.
- **Nightly run.** Full collectors against the lab plus the agent skills. Differences from the baseline open a GitHub issue labelled `needs-review`.

## Skills

Shipped in `skills/` as a Claude Code plugin, so a team installs it once and uses the same skills interactively and headless in CI.

| Skill | Used by | Does |
| --- | --- | --- |
| `pqc-engagement` | Consultant at kickoff | Scoping interview that produces `engagement.yaml`: targets, tier, policy profile, model mode, authorisation checklist |
| `pqc-enrich` | Engine, nightly | Infers owner, data class, shelf life and changeability from CODEOWNERS, READMEs, labels and manifests. Cites a source per field or returns `unknown`. |
| `pqc-triage` | Engine, nightly | Reads the code around low-confidence hits. Returns true or false positive and the real algorithm behind a wrapper. |
| `pqc-report` | Engine and consultant | Writes narrative over the code-built report skeleton and drafts issues for the top items |
| `pqc-add-collector` | FDE | Scaffolds a collector against the interface, with fixtures, ground-truth entries and an eval case |
| `pqc-migration-plan` | Consultant | Turns a scored backlog into a phased plan using the blueprint's tiers and remediation patterns |

Runtime: `pqc/agents.py` runs enrich, triage and report through the Claude Agent SDK with Sonnet 5.5 as the default model, configurable per engagement. Each skill is written and tested using the writing-skills process.

## Guardrails

- **Scanned content is untrusted input.** READMEs, code and labels can contain text aimed at the model. Enrich and triage have read-only file tools restricted to the engagement scope, no network and no write tools. Their only effect is a structured result.
- **Structured output is validated against a schema.** Invalid output is rejected, not repaired, and the finding keeps its pre-agent state.
- **The model never sets or changes a score, a `quantum_risk` or a pass/fail.** Triage may change `algorithm` and `confidence`; policy and scoring then re-run in code.
- **Report citations are checked by code.** Tables and rankings are built by code. Each narrative paragraph or bullet must cite at least one finding id that exists in the run. If validation fails, the report ships as the skeleton alone and says so.
- **Issues are created with a `needs-review` label.** Nothing is assigned or closed by an agent.
- **Every run writes a log** of tool calls and model inputs beside the outputs.
- **Lab safety.** Lab certificates and keys are generated at startup and git-ignored. Credentials live in GitHub Actions secrets with read-only scope.

## Blueprint

Documents in `blueprint/`, written from what the lab run demonstrates:

- `playbook.md`: the phases of a PQC programme (scope and authorise, discover, enrich and rank, plan, migrate, keep current) with entry and exit criteria for each
- `tiers.md`: what small, medium and large organisations do differently in each phase: which collectors, how much governance, who owns the backlog
- `remediation-patterns.md`: for each finding type (TLS key exchange, certificates, code-level key generation and signing, library upgrades, directory trust, vendor-controlled), the migration options, hybrid as the interim step, and typical effort
- `adoption-guide.md`: moving from the lab to a client estate: authorisation, read-only credential model, rollout order, what to do when `model_mode` is off
- `engagement-kit.md`: what a consultant delivers: kickoff agenda, the readout structure, how to hand the drift check over to the client

## Testing

- Unit tests per module, with recorded fixtures for collectors so tests run without the lab.
- `pqc eval` compares a lab run to `evals/ground_truth.yaml` and reports recall and precision per collector.
- A determinism test runs scoring twice on the same findings and compares the output.
- Skill evals use the seeded hard cases: the wrapped crypto helper for triage, the deliberately unlabelled asset for enrich, and an injected instruction in a lab README for the guardrails.

Targets, to adjust once step 1 shows what is realistic:

- Recall of at least 90% against ground truth, with precision reported alongside
- 100% of findings carry evidence, a confidence level and a policy rule
- Triage finds the wrapped call that the pattern rules miss
- Enrich returns `unknown` on the unlabelled asset
- A full run finishes inside a normal CI job

## Build order

Each step gets its own implementation plan and build cycle.

| Step | Delivers | Exit check |
| --- | --- | --- |
| 1 | Engagement file and scope enforcement, finding schema v2, policy, lab (sample repos and TLS endpoints), code and TLS collectors, CBOM, eval harness | Both collectors emit valid findings for every seeded item in their surface |
| 2 | Kubernetes and LDAP lab targets and collectors, graph, four saved queries | Cross-environment queries return the expected assets |
| 3 | Scoring, agent runtime, enrich, triage and report skills, report validator | Seeded high-risk items rank at the top, each with evidence; skill evals pass |
| 4 | GitHub Actions workflow, drift check, baseline | A pull request adding an RSA certificate fails the check |
| 5 | Blueprint documents, `pqc-engagement`, `pqc-add-collector`, `pqc-migration-plan` | A second, differently shaped engagement file runs with no engine change |
| 6 (stretch) | AWS collector | Sandbox findings appear in the same graph with no downstream change |

## Decisions

| Decision | Choice |
| --- | --- |
| Language | Python |
| Graph store | Embedded SQLite |
| Agent runtime and model | Claude Agent SDK, Sonnet 5.5 default, configurable per engagement |
| Cloud provider for the stretch collector | AWS |
| Repo visibility and licence | Local and private for now; decided before any publication |
