# pqc-discovery

`pqc-discovery` is an open-source accelerator for post-quantum cryptography
(PQC) discovery. Start with one approved service, turn cryptographic evidence
into a ranked migration backlog, assign owners, and compare later runs with a
baseline. The CLI collects evidence, optional skills assist with triage and
planning, and the blueprint guides the engagement.

[See the model-off workflow](docs/design.md#model-off-workflow).

**A sample finding** (from the synthetic lab; the field names are the ones the
tool records):

| Field | Value |
| --- | --- |
| Where | `repo/payments/keys.py`, RSA 2048 key generation |
| Risk | Classical encryption: traffic recorded today can be decrypted later |
| What it protects | Customer data that must stay confidential for 7 years (declared in the engagement file) |
| Who can change it | `@team-payments` |
| Priority and effort | 80 of 100, medium effort |
| What closes it | The same target is run again, the finding is gone and the drift check passes; the owner confirms that representative clients still connect |

![The code-only quickstart: a scan of the lab's sample code, the drift check passing, and the top of the ranked backlog](docs/demo.gif)

The recording is the code-only [Quickstart](#quickstart) on the synthetic lab,
with the lab running (16 findings; 15 without it). `docs/demo.tape` re-records it.

| If you are | Start with | You will be able to |
| --- | --- | --- |
| A security leader or buyer | The [one-page brief](blueprint/brief.md), then the [worked example](blueprint/worked-example.md) | See what a finding looks like, the decision it supports, and what an engagement delivers |
| A security or platform engineer | [Code-only quickstart](#quickstart), then [start or extend an engagement](#start-or-extend-an-engagement) | Try the sample, then plan the scope and permissions for a service |
| A contributor | [Contributing guide](CONTRIBUTING.md), then the [design guide](docs/design.md) | Add a rule, collector or fixture that produces compatible findings |

## Quickstart

From the repository root, use Python 3.11+ and [uv](https://docs.astral.sh/uv/)
to scan the lab's sample code with the model off. This demo runs without Docker.

```bash
uv sync --locked
source .venv/bin/activate   # once per terminal; puts `pqc` on the path
pqc validate engagements/lab/engagement.yaml
pqc run engagements/lab/engagement.yaml --only code --no-model
pqc drift engagements/lab/engagement.yaml
```

Without activating the environment, put `uv run` in front of each command
(`uv run pqc validate …`).

Open `engagements/lab/out/report.md` to see the findings and coverage. The
drift output marks the network, cluster and cloud collectors as not run.
One sample certificate is generated when the lab starts, so this scan reports
one finding fewer than the full lab.

## Start or extend an engagement

Create a private `engagement.yaml` for one approved service. Use the
[worked example](blueprint/worked-example.md) for the file layout and the
[adoption guide](blueprint/adoption-guide.md#read-only-credentials) for
permissions. Put the approved repositories and TLS endpoints in `scope`,
enable the `code` and `tls` collectors, and record known owners and data
lifetime under [`assets`](#declaring-what-the-tool-cannot-see).

```bash
pqc validate path/to/engagement.yaml
pqc run path/to/engagement.yaml --no-model
```

Review the scope printed by `validate` before running collectors. Use
`out/run.json` and `out/report.md` beside the engagement file to review
coverage gaps and assign a first change. Use the same approved scope and
[closure checks](#closing-a-finding) when verifying it.

| Goal | Where to start |
| --- | --- |
| Add an approved target to the same service | Update `scope` and `collectors` in the engagement file, record known asset facts, and run `pqc validate` again. Start a separate engagement and baseline for another service or business unit. |
| Add a detection rule or evidence source | Add code patterns under [`rules/`](rules/) with a synthetic test. For a new surface, follow the [collector guide](CONTRIBUTING.md#adding-a-collector) and the [`pqc-add-collector` skill](skills/skills/pqc-add-collector/SKILL.md). |
| Use or add a skill | Use [`pqc-engagement`](skills/skills/pqc-engagement/SKILL.md) to define scope and [`pqc-migration-plan`](skills/skills/pqc-migration-plan/SKILL.md) to plan the backlog. For a new plugin skill, define its inputs, scope checks and outputs in `skills/skills/<name>/SKILL.md`. |
| Reuse assets | Reuse the [engagement kit](blueprint/engagement-kit.md), [remediation patterns](blueprint/remediation-patterns.md) and [versioned policy profiles](blueprint/adoption-guide.md#your-own-policy-profile). Keep customer evidence, commitments and the accepted baseline with that engagement. |

## Status

The reference implementation is tested on a synthetic lab. Collectors cover
code, TLS, LDAP, Kubernetes and AWS. The engine produces a CBOM, dependency
graph, scores, a ranked report and drift results. It also supports accepted
findings, declared asset facts, commitments and versioned policy profiles.
The repo includes six skills and a migration blueprint for engagements of
different sizes.

## Requirements

The full lab uses the following tools.

- Python 3.11+ and [uv](https://docs.astral.sh/uv/)
- Docker with Compose (either the `docker compose` plugin or standalone `docker-compose`), with about 1 GB of memory free for the lab
  The lab also runs an AWS emulator (moto) in a container; no AWS account is needed.
- `kubectl`
- OpenSSL 3.5 or later on the host (needed to see hybrid key exchange). The
  macOS system `openssl` is LibreSSL and will not work: `brew install openssl@3`
  and, if it is not found automatically, set `PQC_OPENSSL` to the binary.
- On Linux without OpenSSL 3.5, `PQC_OPENSSL="$PWD/lab/openssl-in-docker.sh"`
  uses the lab image's OpenSSL once the lab is up.
- Syft is used for image contents. If the `syft` binary is not installed, the
  collector runs the pinned `anchore/syft` container instead.
- For the model steps: the Claude Agent SDK (`uv sync` installs it) and a
  logged-in `claude` CLI. Without them, or with `--no-model`, the run still
  produces scores, the ranked report and issue drafts.

### Full lab

```bash
uv sync
source .venv/bin/activate
pqc validate engagements/lab/engagement.yaml
lab/up.sh
pqc run engagements/lab/engagement.yaml
pqc eval engagements/lab/engagement.yaml
pqc graph engagements/lab/engagement.yaml
pqc graph engagements/lab/engagement.yaml depends-on --asset ldap/localhost:1636/cert/0
pqc drift engagements/lab/engagement.yaml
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
| `lab/repos/payments` (Python) | RSA-2048 key generation; a helper that loads its crypto library dynamically; an MD5 cache key (accepted, with a reason) |
| `lab/repos/auth` (JavaScript) | ES256 JWT signing; a hardcoded RS256 constant; a cookie cipher with a 128-bit AES key |
| `lab/repos/legacy` (Go) | RSA-2048 key generation; Go 1.22, which has no PQC in its standard library; a SHA-1 fingerprint; a pinned Go curve list; `tlsmlkem=0` in a Dockerfile; an nginx file with a classical, a hybrid and a draft-Kyber curve list; a pinned SSH key-exchange list |
| `lab/repos/directory-client` (Python) | A pinned copy of the directory's RSA certificate |
| `localhost:8443` | Classical key exchange (X25519), RSA-2048 certificate |
| `localhost:8444` | Hybrid key exchange (X25519MLKEM768), ECDSA P-256 certificate |
| `localhost:1636`, `localhost:1389` | LDAP directory over LDAPS and StartTLS, RSA-2048 certificate |
| Kubernetes (`pqc-lab`) | RSA ingress certificate and CA, a cert-manager issuer and certificate request, the RSA service-account signing key, an image carrying OpenSSL 1.1.1 |
| AWS emulator (`127.0.0.1:15000`) | An RSA-2048 KMS key used for encryption, an ECDSA P-256 signing key, an RSA certificate in ACM, a load balancer with one classical and one hybrid listener policy |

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

## Taking it to an estate

`blueprint/` is the method: [playbook](blueprint/playbook.md),
[tiers](blueprint/tiers.md), [remediation patterns](blueprint/remediation-patterns.md),
[adoption guide](blueprint/adoption-guide.md) and
[engagement kit](blueprint/engagement-kit.md), with a
[discovery guide](blueprint/discovery-guide.md), a
[leadership brief](blueprint/leadership-brief.md), notes on
[staying vendor neutral](blueprint/vendor-neutrality.md) and the
[issues and roadblocks](blueprint/risks-and-roadblocks.md) to expect.
Start at [blueprint/README.md](blueprint/README.md).

An estate is one engagement file. `pqc validate` checks it and lists every
target in scope, without contacting anything; attach that to the sign-off.
With a cluster in scope, a run also pulls pod images from their registries. The repo has two engagements over the same lab to show the shape:

| Engagement | Tier | Collectors | Model |
| --- | --- | --- | --- |
| `engagements/lab/engagement.yaml` | small | code, tls, ldap, k8s, aws | on |
| `engagements/lab-perimeter/engagement.yaml` | medium | tls, ldap | off |

Three skills in `skills/` support the people doing the work:

| Skill | Use it to |
| --- | --- |
| `pqc-engagement` | Turn kickoff notes into an engagement file, leaving out what is not owned or authorised |
| `pqc-migration-plan` | Turn the ranked backlog into phases, using the blueprint's patterns |
| `pqc-add-collector` | Add a collector for a surface the tool does not read yet |

## Drift check

`engagements/lab/baseline/cbom.json` is the accepted state of the estate, and
it is committed. `pqc drift` compares the last run with it, by finding id.

```bash
pqc run engagements/lab/engagement.yaml --only code --no-model
pqc drift engagements/lab/engagement.yaml
```

It exits 1 when the run has a finding at quantum risk (`hndl` or `signature`)
that the baseline does not hold at that risk: a new finding, or a known one
whose risk has moved into one of those two. It exits 0 otherwise, and 2 when it
cannot compare (no run, no baseline, a baseline it cannot read). Other new
findings, other risk changes and findings that are gone are listed and do not
fail it; `--fail-on any` makes any difference fail. Collectors that did not run
are not compared.

When the policy file differs from the one the baseline was made with, the
output says so, with both versions. That line alone does not fail the check.

### Closing a finding

A finding is closed when the same target is run again and the finding is gone,
or is now classified `hybrid`, `pqc` or `adequate`, and the drift check passes.
The tool reads configuration and what a server offers. It does not test that
clients still connect after a change: the owner checks that with representative
clients before the change is accepted.

To accept a change, update the baseline in the same pull request so the
acceptance is visible in review:

```bash
pqc drift engagements/lab/engagement.yaml --accept
git add engagements/lab/baseline/cbom.json
```

`--accept` adds the run's findings and removes nothing, so it is safe from a
checkout without the lab. It is refused when a surface failed. To drop entries
that are gone, run every collector against the lab and use `--accept --prune`.

Two things to expect in the output:

- On a checkout, `repo/directory-client/trust/directory.pem` is listed as no
  longer found. The lab exports that file at startup and it is git-ignored.
- Files a collector could not scan (Semgrep skips some paths by default, such
  as `tests/` and `vendor/`) are listed under "not fully examined". The check
  says nothing about cryptography in those files.

`.github/workflows/discover.yml` runs this two ways:

| Job | When | What it does |
| --- | --- | --- |
| `test`, `drift` | Every pull request | Unit tests; code collector on the checkout, no model, no secrets; fails on new cryptography at quantum risk |
| `nightly` | 03:17 UTC and on demand | Starts the lab, runs every collector, and opens or updates one `needs-review` issue when anything differs from the baseline |

The nightly job uses the model only if the repository has an
`ANTHROPIC_API_KEY` secret. Without it the run uses `--no-model`.

## Accepting a finding

Some findings need no action: an MD5 that names cache entries, a test double.
Record the decision in `accepted.yaml` beside the engagement file:

    accepted:
      - finding: code:0123456789ab
        reason: MD5 names cache entries here; it protects nothing.
        by: platform team
        until: 2027-12-31

The finding stays in the inventory, the CBOM and the drift baseline. It leaves
the ranked backlog and the issue drafts, and the report lists it under
"Accepted" with the reason. After the `until` day it returns to the backlog.
The lab accepts one finding this way, in `engagements/lab/accepted.yaml`.

An acceptance follows the finding's id. Code findings are numbered per file in
line order, so a new call of the same kind added above an accepted one takes
its number and its acceptance. When a file holds more than one finding of an
accepted kind, the report says so; check the acceptance then.

## Declaring what the tool cannot see

No collector can see who owns an asset, what data it protects, how long that
data must stay secret, or how hard the asset is to change. State them in the
engagement file, by location prefix:

    assets:
      "repo/payments":
        owner: "@team-payments"
        data_class: customer
        shelf_life_years: 7
        changeability: own

A declaration fills a value only where it is unknown, and a longer prefix
overrides a shorter one. The one exception: a finding in a configuration file
is assumed to be a configuration change, and a declared changeability replaces
that assumption. Without these the ranking uses the policy's defaults
and the report says which rankings rest on assumptions.

## Commitments

A backlog item is not owned until someone says who will change it, how, and by
when. Record that in `commitments.yaml` beside the engagement file:

    commitments:
      - finding: tls:0123456789ab
        owner: platform team
        path: tls-key-exchange
        by: 2027-03-31

`path` is one of the remediation patterns in `blueprint/remediation-patterns.md`.
The report lists every commitment on a backlog item by date, marks the overdue
ones, and names up to five of the highest ranked items that have none. A
commitment on a finding that is accepted or dismissed is noted, not listed. It also separates quick wins
(classical key exchange a configuration change can fix) from the slower
signature and certificate track.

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
- The AWS collector checks that the credentials belong to the account named
  in the engagement file before it reads anything, and can issue only a fixed
  list of read-only calls, none of which returns key material.
- The lab's AWS target is a local emulator. An emulator endpoint must be a
  loopback address and is sent dummy credentials, never real ones.
- The code collector reads configuration files for three settings only
  (nginx curve lists, SSH key-exchange lists, Go's `tlsmlkem=0`) and never
  quotes a line. It does not open a file whose name marks it as an environment
  or secrets file (a name starting `.env`, containing `secret`, or with `env`
  as a dotted part).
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

## Related work

These open-source projects cover related parts of PQC discovery and
migration.

- [PostQuant](https://github.com/postquantdev/postquant) scans code and TLS,
  grades findings, and exports CycloneDX CBOM and SARIF reports.
- [CBOMkit](https://github.com/cbomkit/cbomkit) generates, stores and visualizes
  cryptographic inventories and evaluates them against policies.
- [quantum-safe](https://github.com/DrCintas/quantum-safe) is an agent skill for
  planning, implementing and testing code-level PQC migrations.

`pqc-discovery` focuses on the engagement around the inventory. It brings
coverage gaps, declared asset context, versioned risk scoring, owner
commitments and baseline comparison into the same workflow.

The weak-cryptography and pinned-configuration checks were prompted by a
comparison with the quantum-safe agent skill by Alvaro Cintas
(github.com/DrCintas/quantum-safe, MIT). No code or text was taken from it.

## Responsible use

This tool is for finding weak cryptography in systems you own or are
authorised in writing to assess. Do not run it against anyone else's systems.
Its output describes an estate's weaknesses: store and share it as you would
any security finding.

## Contributing

See `CONTRIBUTING.md` for the rules and the workflow, `SECURITY.md` to report
a vulnerability, and `CODE_OF_CONDUCT.md`. New here? Start with the
[one-page brief](blueprint/brief.md) and the
[worked example](blueprint/worked-example.md).

## License

MIT; see `LICENSE`. One vendored lab file is under Apache 2.0; see
`THIRD_PARTY_NOTICES.md`.
