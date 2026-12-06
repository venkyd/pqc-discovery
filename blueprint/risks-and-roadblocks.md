# Issues and roadblocks to expect

What goes wrong in a migration, technically and organisationally, and what
unblocks it. The last column of the first table says whether the lab in this
repo shows the issue.

## Technical issues

| Issue | How it shows up | What to do | In the lab |
| --- | --- | --- | --- |
| A library too old for PQC | `no_pqc_support`; everything built on it is blocked | `library-upgrade`, before anything else | Yes: the image with OpenSSL 1.1.1, and Go 1.22 in the legacy repo |
| The probe cannot see hybrid | A hybrid endpoint reported as classical | Use OpenSSL 3.5 or later for the probe | Yes: the hybrid endpoint on port 8444 is detected only with such a probe |
| A client pins a certificate | Rotation breaks the client | `directory-trust`; find dependants first | Yes: the directory client |
| An algorithm is hardcoded | Changing it needs a code change in every verifier | `code-signing` | Yes: the auth repo |
| Crypto reached indirectly | Pattern rules miss it | `needs-triage`, with the model or by hand | Yes: the dynamic import in the payments repo |
| Exposure cannot be observed | Rankings rest on a default | Declare exposure in the engagement file | Yes: declared in both lab engagements |
| Paths the scanner skips | Listed as not fully examined | Scan them deliberately, or accept the gap in writing | Not seeded |
| Larger keys, signatures and handshakes | Failures at inspection proxies, older middleboxes, packet-size limits | Test on the real path before rollout; keep a rollback | Not seeded |
| Clients that cannot validate PQC signatures | A PQC-only chain fails for them | Keep the classical chain until every relying party is ready | Not seeded |
| A certificate authority that cannot be upgraded in place | Migration needs a parallel hierarchy | Check the product's own documentation; if so, plan it as a rebuild | Not seeded |
| Hardware capacity | Heavier operations on HSMs and appliances | Capacity-test; align with the refresh cycle | Not seeded |
| Standards still moving | Composite certificate formats are drafts | Do not hardcode; choose by configuration | Not seeded |

## Organisational roadblocks

| Roadblock | Sign | What unblocks it |
| --- | --- | --- |
| Nobody owns it | The backlog has no name on it | The first leadership decision |
| Authorisation is slow | Scope stays unsigned | One sign-off per environment owner, with `pqc validate` output attached |
| Data rules forbid the model | Legal or risk says no | Run with the model off; fill exposure and owners by hand |
| The inventory is treated as a project | A spreadsheet from last year | Commit the baseline; turn on the pull-request check |
| A noisy first inventory | Teams stop reading it | Exclude what is not at risk; rank; show evidence |
| Competing change and freezes | Fixes slip a quarter at a time | Leadership ranks it; start with configuration-only fixes |
| Suppliers do not answer | No dates in writing | The supplier questions, then escalation, then the contract |
| Hardware cycles | A fix waits for a refresh | Start the conversation now; plan interim controls |
| Skills | Few people who know PKI and protocols | The patterns, the skills, and one team that helps the others |
| False comfort | Hybrid on the perimeter is reported as done | Report by risk category and by surface, including the gaps |
| A fragmented estate | One run cannot cover it | One engagement per unit or platform, as in the tiers table |

## What the tool cannot tell you

- Whether an endpoint faces the internet.
- How long data must stay secret.
- What a supplier will ship, and when.
- Whether a migration preserved function, isolation, availability and recovery.
- Anything about a surface with no collector.
