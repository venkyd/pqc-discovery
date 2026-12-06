# Blueprint Guidance Additions: Design

Dec 5, 2026. Extends step 5, Task 3 (`docs/superpowers/plans/2026-12-05-step5-blueprint-consultant-skills.md`). It adds four blueprint documents and amends three. It changes no engine code.

## Purpose

The blueprint as planned tells a consultant how to run the tool in each phase. It does not yet tell:

- a leader what only they can decide, and what to ask for each quarter
- a team how to judge whether discovery is complete, and where cryptography hides in each environment
- a client how to stay vendor neutral, including where this repo itself is not
- anyone what will go wrong, technically and organisationally, and what unblocks it
- a team in a hurry what the shortest credible path is

**Success looks like.** A reader in any of these roles finds their answer in one document, every claim in it is either demonstrated by the lab or attributed to a named source, and `tests/test_blueprint.py` still stops the documents drifting from the tool.

## Constraints

All step 5 constraints apply. Three points are sharpened here.

- **Sources.** A statement is allowed only if the lab demonstrates it or a named source says it. The sources this addition may cite are listed under "Named sources". Check each one when writing; do not go beyond what it says.
- **No engine change.** Nothing here adds a schema field, a risk category, a policy profile, a collector or a command. Ideas that need one are listed under "Deferred to step 6".
- **Prose and the command test.** `test_every_pqc_command_and_flag_named_exists` matches the lowercase word `pqc` followed by a space and a word. In prose write "PQC" in capitals, and write `pqc-discovery` with its hyphen, so that only real commands match.

## Named sources

| Source | Use it for |
| --- | --- |
| FIPS 203, 204, 205 (August 2024) | Which algorithms are the standards |
| NIST IR 8547, final (October 2026) | Classical public-key algorithms deprecated after 2030, disallowed after 2035; earlier dates for high-value federal systems |
| Executive Order 14412 (22 June 2026) | The federal policy the NIST roadmap implements |
| Joint statement by ONCD, NSA and CISA (2 December 2026) | AI companies disclosed discoveries affecting some cryptography in use; assessed as no immediate and widespread threat; industry and government should upgrade without delay |
| NSA advisory accompanying that statement (2 December 2026) | National security system owners, operators and vendors should accelerate the move to PQC immediately |
| CycloneDX 1.6 | The CBOM format |
| A vendor's own product documentation | One platform fact at a time, with the link, for example that a certificate authority product cannot be upgraded to PQC in place |

The details behind the December 2026 statement are not public. The blueprint says so and does not speculate about which algorithms are affected.

## Files

- Create: `blueprint/discovery-guide.md`, `blueprint/leadership-brief.md`, `blueprint/vendor-neutrality.md`, `blueprint/risks-and-roadblocks.md`
- Modify: `blueprint/README.md`, `blueprint/playbook.md`, `blueprint/adoption-guide.md`, `tests/test_blueprint.py`

The six playbook phases, the eight remediation patterns and the tiers table are unchanged, so Tasks 4 to 6 of step 5 are unaffected.

## Test changes

Extend `tests/test_blueprint.py`. The existing parametrised tests then cover the new documents for title, links from the README, commands, paths and placeholders.

```python
DOCS = ["README.md", "playbook.md", "tiers.md", "remediation-patterns.md",
        "adoption-guide.md", "engagement-kit.md", "discovery-guide.md",
        "leadership-brief.md", "vendor-neutrality.md", "risks-and-roadblocks.md"]

REQUIRED_SECTIONS = {
    "discovery-guide.md": ["What needs migrating", "Two directions",
                           "Surfaces and collectors", "Where cryptography lives",
                           "What every finding must carry", "Judging completeness",
                           "Common mistakes"],
    "leadership-brief.md": ["Why now", "Decisions only leadership can take",
                            "What to ask for each quarter", "What to expect",
                            "First ninety days"],
    "vendor-neutrality.md": ["Principles", "How this repo applies them",
                             "Where this repo is not neutral yet",
                             "Evaluating a vendor tool", "Questions for every supplier",
                             "Contract points", "Avoiding new lock-in"],
    "risks-and-roadblocks.md": ["Technical issues", "Organisational roadblocks",
                                "What the tool cannot tell you"],
    "adoption-guide.md": ["Fast start"],
}


@pytest.mark.parametrize("name,titles", REQUIRED_SECTIONS.items())
def test_required_sections_are_present(name, titles):
    found = sections(read(name))
    for title in titles:
        assert title in found, (name, title)


def test_the_playbook_states_a_migration_order():
    text = read("playbook.md")
    assert "### Migration order" in text
    order = text.split("### Migration order", 1)[1]
    for risk in ("`no_pqc_support`", "`hndl`", "`signature`"):
        assert risk in order, risk
    assert order.index("`no_pqc_support`") < order.index("`hndl`") < order.index("`signature`")


def test_every_technical_issue_says_whether_the_lab_shows_it():
    table = sections(read("risks-and-roadblocks.md"))["Technical issues"]
    rows = [r for r in table.splitlines() if r.startswith("|") and "---" not in r][1:]
    assert rows
    for row in rows:
        last = row.strip("|").split("|")[-1].strip()
        assert last.startswith(("Yes", "Not seeded")), row


def test_neutrality_names_its_own_dependencies():
    body = sections(read("vendor-neutrality.md"))["Where this repo is not neutral yet"]
    for name in ("Semgrep", "Syft", "model"):
        assert name in body, name
```

Write the tests first and see them fail, as in Task 3.

## Document content

Plain prose, as in Task 3: sentences say what to do and why, tables carry comparisons. The content below is binding; the wording around it is the writer's.

### `blueprint/discovery-guide.md` (title "Discovery guide")

**`## What needs migrating`.** Anything that uses public-key cryptography to agree a key or to sign: RSA, elliptic-curve and Diffie-Hellman. Map this to the risk categories in `policy/nist.yaml`: `hndl` for key exchange and encryption, `signature` for signing, `weakened` for short symmetric keys, `no_pqc_support` for a library that cannot do PQC at all. State what is not a finding: AES at 256 bits and modern hashes. State that `hybrid` and `pqc` score zero. Explain the two clocks in two sentences: recorded traffic is exposed today, a signature only once a break exists, which is why `hndl` outranks `signature`.

**`## Two directions`.** Top-down: start from the services and data that must stay secret longest, list what protects them, and put those targets in the engagement scope first. Bottom-up: run every collector the scope allows. Top-down gives the high-value tier quickly; bottom-up finds what nobody knew about. Do both.

**`## Surfaces and collectors`.** One table, and it must be honest about gaps.

| Surface | What to look for | Covered by | Gap |
| --- | --- | --- | --- |
| Source code and dependencies | Crypto API calls, hardcoded algorithms, library versions | `code` collector and the rules for Python, JavaScript and Go | Other languages; paths the scanner skips are listed as not fully examined |
| Network endpoints | Negotiated key exchange group, certificate chain | `tls` collector | The probe needs OpenSSL 3.5 or later to see hybrid groups |
| Directory | LDAPS and StartTLS certificates, clients that pin them | `ldap` collector | Certificate authority configuration and templates are not read |
| Kubernetes | TLS secrets, issuers, the service-account signing key, image contents | `k8s` collector | Service mesh configuration |
| Keys, HSMs and key services | Key types, wrapping keys, rotation | None | Inventory by hand from the key service's own export |
| Data at rest | Encrypted stores and backups, how data keys are wrapped | None | Plan by hand from storage and backup configuration |
| Cloud provider services | Key service, certificate service, load balancer TLS policy | None | A cloud collector is a stretch goal |
| Mainframe, payment hardware, devices | Firmware and platform cryptography | None | The platform vendor's own discovery tool, brought in as a collector |
| Suppliers | Cryptography inside products and services you do not run | None | Attestations, tracked by hand |

**`## Where cryptography lives`.** A scoping checklist, labelled as such and not as a coverage claim. Rows: on-premises (load balancers, web servers, internal certificate authorities, SSH keys, VPN tunnels, database encryption, keystores, backups); public cloud (key service, certificate service, load balancer and edge TLS policies, customer-managed keys, workload identity keys, VPN), written provider-neutrally with a note to name the provider's services in the engagement notes; directory and identity (directory server certificates, certificate templates, certificate-based logon, federation signing certificates, application trust stores); Kubernetes (cluster PKI, service-account signing key, ingress secrets, issuers, mesh, secrets encryption, image signing, libraries inside images); build and release (package, image and update signing).

**`## What every finding must carry`.** From the schema: evidence, confidence and the policy rule that classified it. For ranking: owner, data class, shelf life, exposure, changeability, any of which may be unknown and is then listed as assumed. For the plan, held in the plan and not in the finding: a migration path and a retirement date. A finding without an owner, a path and a date is not planned.

**`## Judging completeness`.** `pqc run` exits 0 only when every surface was examined. Read the coverage table before the ranking. Report scope listed against scope examined, and count what is unknown. Recall and precision from `pqc eval` describe the lab, not an estate. Discovery is repeated, not finished: the drift check is what keeps it true.

**`## Common mistakes`.** Flagging symmetric encryption and hashes; trusting a probe that cannot offer a hybrid group; assuming exposure when it must be declared in the engagement file; scanning production only; counting certificates without asking what depends on them (`pqc graph` with `depends-on`); treating the first inventory as final.

### `blueprint/leadership-brief.md` (title "Leadership brief")

Two pages at most. No commands in the first three sections.

**`## Why now`.** The NIST dates, and the December 2026 statement and advisory, each attributed. One sentence on what the statement did and did not say. One sentence on harvest now, decrypt later.

**`## Decisions only leadership can take`.**

| Decision | Why it cannot be delegated | Playbook phase |
| --- | --- | --- |
| Name one accountable owner for the backlog | It spans security, platform, applications and procurement | 1. Scope and authorise |
| Authorise the scope in writing | The tool refuses anything not signed off | 1. Scope and authorise |
| Decide whether estate metadata may go to an external model | It sets `model_mode` and what the run can produce | 1. Scope and authorise |
| Fund several years, not one project | Certificates, suppliers and hardware move on their own cycles | 4. Plan |
| Set the rule for accepting a risk, with an expiry | Otherwise the baseline fills with permanent exceptions | 4. Plan |
| Make a PQC roadmap a condition of purchase | The cheapest control available, and only procurement can enforce it | 4. Plan |
| Escalate to suppliers who do not answer | The slowest critical supplier sets the real date | 5. Migrate |
| Rank this against other change | Teams will not reprioritise on a security request alone | 5. Migrate |

**`## What to ask for each quarter`.** Each item names where the number comes from: surfaces examined against scope (the coverage table); internet-exposed endpoints still on classical key exchange (the `internet-classical-kex` query); classical certificates that outlive 2030 (`long-lived-classical-certs`); owners with the most findings at risk (`owners-by-risk`); how many top items rest on assumed inputs (the report); what was accepted into the baseline and why (the pull requests that changed it); supplier attestations outstanding (tracked by hand).

**`## What to expect`.** Years, not a quarter. Discovery is not migration. A passing drift check means nothing new was introduced, not that the estate is safe. Standards will change again, so the aim is the ability to change algorithms, not one swap.

**`## First ninety days`.** Owner named and scope signed; a first run on code and network endpoints; hybrid key exchange on the internet-exposed endpoints that support it; a committed baseline and the pull-request check; supplier questions sent.

### `blueprint/vendor-neutrality.md` (title "Staying vendor neutral")

**`## Principles`.**

1. Standards, not products: the algorithms are the NIST standards.
2. An open inventory format: the CBOM is CycloneDX and the findings follow a published schema.
3. Policy as data the client owns: the classification rules and weights are one readable file.
4. Replaceable collectors: any scanner can feed the engine if its output is mapped to the schema.
5. An optional model: every run must be useful with the model off, and a model never sets a score or a risk category.
6. The client owns the outputs: the inventory and the baseline live in the client's repository.
7. No algorithm hardcoded: hybrid during the transition, the choice made by configuration.

**`## How this repo applies them`.** A table, principle to file: `schema/finding.schema.json`, `policy/nist.yaml`, the collector interface in `pqc/collectors/`, `model_mode` in the engagement file and the `--no-model` flag of `pqc run`, the committed baseline under `engagements/`.

**`## Where this repo is not neutral yet`.** Say it plainly. The model steps run through one provider's agent SDK. Code scanning uses Semgrep and image contents use Syft. Only the NIST profile exists. For each, state what a replacement would have to satisfy: the same structured result checked by the same code; the same finding schema.

**`## Evaluating a vendor tool`.** A checklist of questions with yes or no answers: Does it export a CycloneDX CBOM? Is there evidence for every finding? Can it run without sending estate data outside? Can you read and edit the policy it applies? Does it use read-only credentials? Which surfaces does it cover, and does it say which it does not? Can it show hybrid key exchange being detected? Can you leave with your inventory and your accepted-risk record?

**`## Questions for every supplier`.** Asked in writing: which products and versions; which algorithms and parameter sets; whether hybrid is supported; published dates, or a statement that there are none; validation status of the cryptographic module; whether the move is in place or needs a parallel deployment; what your own clients and relying parties must support first; what it costs. Record the answer and its date. Do not record a date the supplier has not published.

**`## Contract points`.** In plain language, for counsel to draft, and stated as not legal advice: a commitment to a PQC roadmap; notice when it changes; a cryptographic inventory or attestation for the product on request; the upgrade included in support; an exit right if the dates are missed. Link to the `vendor-controlled` pattern.

**`## Avoiding new lock-in`.** Prefer the standard hybrid groups to a proprietary scheme. Keep keys and certificates portable across providers where the key service allows it. Apply one policy file across every cloud and platform. Do not let one product become the only place the inventory exists.

### `blueprint/risks-and-roadblocks.md` (title "Issues and roadblocks to expect")

**`## Technical issues`.** One table. The last column starts with "Yes" and names the lab asset, or says "Not seeded".

| Issue | How it shows up | What to do | In the lab |
| --- | --- | --- | --- |
| A library too old for PQC | `no_pqc_support`; everything built on it is blocked | `library-upgrade`, before anything else | Yes: the image with an old OpenSSL, Go 1.22 in the legacy repo |
| The probe cannot see hybrid | A hybrid endpoint reported as classical | Use OpenSSL 3.5 or later for the probe | Yes: the hybrid endpoint on port 8444 |
| A client pins a certificate | Rotation breaks the client | `directory-trust`; find dependants first | Yes: the directory client |
| An algorithm is hardcoded | Changing it needs a code change in every verifier | `code-signing` | Yes: the auth repo |
| Crypto reached indirectly | Pattern rules miss it | `needs-triage`, with the model or by hand | Yes: the dynamic import in the payments repo |
| Paths the scanner skips | Listed as not fully examined | Scan them deliberately or accept the gap in writing | Yes: reported by the drift check |
| Exposure cannot be observed | Rankings rest on a default | Declare exposure in the engagement file | Yes: declared in both lab engagements |
| Larger keys, signatures and handshakes | Failures at inspection proxies, older middleboxes, packet-size limits | Test on the real path before rollout; keep a rollback | Not seeded |
| Clients that cannot validate PQC signatures | A PQC-only chain fails for them | Keep the classical chain until every relying party is ready | Not seeded |
| A certificate authority that cannot be upgraded in place | Migration needs a parallel hierarchy | Plan it as a rebuild; cite the product's own documentation | Not seeded |
| Hardware capacity | Heavier operations on HSMs and appliances | Capacity-test; align with the refresh cycle | Not seeded |
| Standards still moving | Composite certificate formats are drafts | Do not hardcode; choose by configuration | Not seeded |

**`## Organisational roadblocks`.**

| Roadblock | Sign | What unblocks it |
| --- | --- | --- |
| Nobody owns it | The backlog has no name on it | The first leadership decision |
| Authorisation is slow | Scope stays unsigned | One sign-off per environment owner; `pqc validate` output attached |
| Data rules forbid the model | Legal or risk says no | Run with the model off; fill exposure and owners by hand |
| The inventory is treated as a project | A spreadsheet from last year | Commit the baseline; turn on the pull-request check |
| A noisy first inventory | Teams stop reading it | Exclude what is not at risk; rank; show evidence |
| Competing change and freezes | Fixes slip a quarter at a time | Leadership ranks it; start with configuration-only fixes |
| Suppliers do not answer | No dates in writing | The supplier questions, then escalation, then the contract |
| Hardware cycles | A fix waits for a refresh | Start the conversation now; plan interim controls |
| Skills | Few people who know PKI and protocols | The patterns, the skills, and one team that helps the others |
| False comfort | Hybrid on the perimeter is reported as done | Report by risk category and by surface, including the gaps |
| A fragmented estate | One run cannot cover it | One engagement per unit or platform, as in the tiers table |

**`## What the tool cannot tell you`.** Whether an endpoint faces the internet; how long data must stay secret; what a supplier will ship and when; whether a migration preserved function, isolation, availability and recovery; anything about a surface with no collector.

### `blueprint/playbook.md` (amend)

- **Opening paragraph.** After the NIST dates, add two sentences on the December 2026 statement and advisory, attributed, including that the assessment was of no immediate and widespread threat.
- **Phase 4, Plan.** Under its body add `### Migration order`, derived from the policy's risk weights and stated as an order, with high-value assets first inside each step:
  1. `no_pqc_support`: library upgrades, because they block the rest
  2. `hndl` on internet-exposed endpoints: enable hybrid key exchange
  3. the remaining `hndl`
  4. data at rest, planned by hand because the tool does not discover it
  5. `signature`, longest-lived certificates and keys first
  6. supplier-controlled items run alongside from the first day

### `blueprint/adoption-guide.md` (amend)

Add `## Fast start`: the shortest credible path, as numbered steps.

1. Scope the internet-facing endpoints and the main repositories only, and get that signed.
2. `pqc validate`, then `pqc run` with `--only code` and `--no-model`, then the network endpoints.
3. Read coverage, then run the `internet-classical-kex` query.
4. Enable a hybrid group on those endpoints where the server library allows it; re-run to confirm.
5. `pqc drift --accept`, commit the baseline, and copy `.github/workflows/discover.yml`.
6. Send the supplier questions.

Close with what not to skip when going fast: the written authorisation and the coverage table.

### `blueprint/README.md` (amend)

Add the four documents to the table, and a second table, "Where to start", by reader: a leader starts with the leadership brief; a consultant with the playbook and the engagement kit; an engineer with the discovery guide and the remediation patterns; procurement with vendor neutrality.

## Deferred to step 6

Each of these needs an engine change and is out of scope here.

- A platform readiness matrix (available, planned, unknown per platform and capability) used by scoring
- Algorithm family on a finding, so the graph can report concentration on one family
- A policy profile for guidance stricter than the NIST dates
- A skill that reads a new advisory and proposes a policy change as a pull request for a human to approve
- Timing a re-rank after a policy change, as a measure of how fast the estate can respond
- Collectors for cloud key services and for certificate authority configuration

## Exit check

- `uv run pytest tests/test_blueprint.py -q` passes, then `uv run pytest -q`.
- Every "Yes" in the technical issues table names an asset that `evals/ground_truth.yaml` contains.
- A reader can go from `blueprint/README.md` to their starting document in one click.
- No sentence in the four new documents lacks either a lab demonstration or a named source.
