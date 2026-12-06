# PQC migration blueprint

This is the method that the tool in this repo supports: how an organisation
finds where it uses cryptography that a quantum computer will break, decides
what to change first, changes it, and keeps new uses from appearing. It is
written from what the lab run in this repo demonstrates. Where it relies on a
standard, it names the standard.

It is for the consultant or engineer who takes the tool to a real estate. The
tool produces the inventory, the ranking and the drift check. The blueprint
says what to do with them, and what changes with the size of the organisation.

| Document | What it gives you |
| --- | --- |
| [Playbook](playbook.md) | The six phases, with what must be true to enter and to leave each one |
| [Tiers](tiers.md) | What changes for a small, medium or large organisation |
| [Remediation patterns](remediation-patterns.md) | For each kind of finding: the options, the interim step, the effort and how to verify |
| [Adoption guide](adoption-guide.md) | Authorisation, read-only credentials, rollout order and running without a model |
| [Engagement kit](engagement-kit.md) | Kickoff agenda, deliverables, readout structure and handing over the drift check |

## What this does not cover

- **Remediation is not automated.** The tool drafts issues; people make the changes.
- **Hardware is not discovered.** HSMs, payment hardware and mainframes have no collector.
- **Data at rest is not scanned.** Stored ciphertext and backups are planned by hand.
- **Supplier attestations are tracked by hand.** The tool does not read a vendor's roadmap.
- **Only the NIST profile exists.** `policy/nist.yaml` is the one policy file. A
  CNSA 2.0 profile needs a risk category the tool does not have yet: PQC that is
  below the required parameter set.
