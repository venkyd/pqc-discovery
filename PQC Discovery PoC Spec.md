# PQC Discovery PoC: Spec

Dec 5, 2026 · @dan

## Purpose

**Hypothesis.** Deterministic scanners plus a small set of governed agents can turn a mixed estate (code, TLS endpoints, Kubernetes, a directory, one cloud account) into an evidence-backed, ranked PQC backlog, and keep it current in CI without manual effort.

**Done looks like.** One command, or one GitHub Actions run, against a synthetic lab produces:

- a cryptographic bill of materials (`cbom.json`)
- a graph you can query across environments
- a ranked backlog where every item cites its evidence
- GitHub issues for the top items, labelled for human review
- a failing check when a pull request introduces new quantum-vulnerable cryptography

**Not the goal.** Remediation, production coverage, or completeness. The PoC proves the pattern on a small surface.

## Scope

| In scope | Out of scope |
| --- | --- |
| Code and dependency scan of sample repos | Any real or employer system |
| TLS endpoint probing of lab services | HSMs, mainframe, payment hardware |
| Kubernetes discovery on a local cluster | Automated remediation or key rotation |
| LDAPS discovery against a directory container | Data-at-rest scanning of real stores |
| One cloud collector in a sandbox account (stretch) | Vendor attestation collection |
| Enrichment, scoring, reporting, CI drift check | UI beyond a markdown report |

**Safety rules for a public repo**

- Synthetic targets only. Never point a collector at a system you do not own, and keep this entirely separate from employer infrastructure, data, and credentials.
- Collectors emit metadata (algorithm, key size, location), never key material.
- Lab certificates and keys are generated at startup and git-ignored.
- Cloud and model API credentials live in GitHub Actions secrets with read-only scope.

## Architecture

&#91;embedded content: PoC architecture · lab, collectors, graph, 3 stages, outputs, CI\]

The split of responsibilities is the design. Collectors and scoring are plain code so results are repeatable. The model is used only where judgment over unstructured context is needed: inferring ownership and data sensitivity, triaging ambiguous code hits, and writing the report.

## Repo layout

```
pqc-discovery/
  README.md            quickstart and demo walkthrough
  SPEC.md              this document
  lab/                 docker-compose services, local cluster config, seed script
  collectors/
    code/              crypto usage rules for source and dependencies
    tls/               endpoint handshake probe
    k8s/               cluster PKI, secrets, issuers, mesh, image SBOMs
    ldap/              LDAPS and StartTLS certificate probe
    cloud/             one provider, read-only (stretch)
  schema/              finding.schema.json
  policy/              pqc-policy.yaml (vulnerable algorithms, weights)
  graph/               loader and saved queries
  agents/              enrich, triage, report, prompts
  evals/               ground_truth.yaml, run_eval.py
  .github/workflows/   discover.yml
  out/                 cbom.json, findings.json, report.md (git-ignored)
```

## Finding schema

Every collector emits the same record. This contract is what lets collectors be added per environment without touching anything downstream.

```json
{
  "id": "k8s-ingress-shop-tls-001",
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
    "quantum_vulnerable": true
  },
  "evidence": "certificate metadata, not_after 2031-03-01",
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

`cbom.json` is generated from these records in the CycloneDX format, which has a cryptographic asset type, so the output is portable to other tools.

## Components

### Lab

A small estate with known answers. Each target is seeded with specific quantum-vulnerable cryptography, recorded in `evals/ground_truth.yaml`.

| Target | What it contains | Seeded findings |
| --- | --- | --- |
| Sample repos | Two or three small services in different languages | RSA key generation, ECDSA JWT signing, a hardcoded algorithm constant, one wrapped helper that hides the call |
| TLS endpoints | Web server containers | One classical-only key exchange, one hybrid-enabled endpoint as the negative case |
| Local Kubernetes | A single-node cluster with ingress, a certificate issuer and a sample app | RSA ingress certificate, service account signing key, an image carrying an old crypto library |
| LDAP directory | A directory server container with LDAPS, plus one client app that binds to it | RSA server certificate, client trust store pinned to it |
| Cloud sandbox (stretch) | An empty project or account with a few keys and a load balancer | An RSA key in the key service, a legacy TLS policy |

### Collectors

| Collector | Approach | Candidate tooling |
| --- | --- | --- |
| Code | Pattern rules for crypto APIs per language, plus dependency manifests | Semgrep with custom rules |
| TLS | Handshake against each endpoint, record negotiated key exchange and certificate chain | testssl.sh or sslyze |
| Kubernetes | Read-only API queries for secrets of type TLS, issuers, service account keys; SBOM per image | kubectl or a client library, Syft |
| LDAP | Connect over LDAPS and StartTLS, record certificate and negotiated parameters | openssl s\_client |
| Cloud | Read-only asset and key inventory for one provider | The provider's asset inventory API |

Tooling names are candidates to validate in the first milestone, not commitments.

### Graph

Nodes: asset, algorithm, key or certificate, data class, owner, environment. Edges: uses, protects, owned by, depends on, runs in. Start with an embedded store so the PoC has no server to run; move to a graph database only if queries need it.

Saved queries that make the demo:

- Internet-exposed assets whose key exchange is classical only
- Certificates that expire after 2030 and are signed with RSA or ECDSA
- Everything that depends on the directory's LDAPS certificate
- Owners ranked by number of high-priority findings

### Agents

| Agent | Reads | Writes | Why a model |
| --- | --- | --- | --- |
| Enrich | CODEOWNERS, READMEs, labels, manifests | The enrichment block, with sources, or `unknown` | Ownership and sensitivity are stated in prose and convention, not fields |
| Triage | Code around low-confidence scanner hits | True or false positive, and the real algorithm behind a wrapper | Pattern rules miss indirection and custom helpers |
| Report | Scored findings and graph query results | `report.md` and draft issues | Turns ranked data into something an owner will act on |

### Scoring

Plain code driven by `policy/pqc-policy.yaml`, never the model. Priority combines data shelf life, exposure, and cryptographic function (key exchange and encryption rank higher today because of harvest-now-decrypt-later; signatures rank by how long the key or certificate lives). Effort to change is reported as a separate axis so the backlog can be read as priority against effort.

### Guardrails

- Read-only credentials and a fixed tool allowlist per agent
- Structured output validated against the schema; invalid output is rejected, not repaired
- Every sentence in the report references a finding id
- Enrichment must cite a source or return `unknown`
- Issues are created with a `needs-review` label; nothing is assigned or closed by an agent
- Every run writes a log of tool calls and model inputs alongside the outputs

## Milestones

| Milestone | Delivers | Exit check |
| --- | --- | --- |
| M0 Lab and contract | Lab starts with one command, finding schema, ground truth file | Seeded items are listed and verifiable by hand |
| M1 First two collectors | Code and TLS collectors, `cbom.json` | Both emit valid records for every seeded item in their surface |
| M2 Kubernetes, LDAP, graph | Two more collectors, graph loader, four saved queries | Cross-environment queries return the expected assets |
| M3 Agents and scoring | Enrich, triage, deterministic scoring, report, draft issues | Report ranks the seeded high-risk items at the top, each with evidence |
| M4 CI and drift | Workflow on pull request and nightly, diff against last CBOM | A pull request adding an RSA certificate fails the check |
| M5 Cloud (stretch) | One read-only cloud collector | Sandbox findings appear in the same graph with no downstream change |

## Success criteria

Proposed targets, to adjust once M1 shows what is realistic:

- Recall of at least 90% against the seeded ground truth, with precision reported alongside
- 100% of findings carry evidence and a confidence level
- Same inputs produce the same scores on every run
- The triage agent finds the wrapped crypto call that the pattern rules miss
- Enrichment returns `unknown` rather than a wrong owner on the deliberately unlabelled asset
- A full run finishes inside a normal CI job

## Open decisions

- [ ] Public or private repo, and under which account
- [ ] Language for collectors and agents (Python is the default assumption)
- [ ] Which model and agent framework, and the budget per run
- [ ] Which cloud provider for the stretch collector
- [ ] Embedded graph store or a graph database from the start
- [ ] Licence, if public
