# One-page brief

For anyone meeting this repo for the first time. It says what problem the repo
addresses, how, what you need before you start, and how the work is phased.

**In one sentence:** it finds where an organisation uses cryptography that a
quantum computer will break, ranks what to fix first, and tracks who has
committed to fix it by when.

## The problem

Most public-key cryptography in use today (RSA, elliptic curves) will be
breakable by a large quantum computer. Two things make that urgent now:

- **Recorded traffic.** An attacker can record encrypted traffic today and
  decrypt it later, so data that must stay secret for years is already exposed.
- **Nobody has the list.** Cryptography is scattered across code, servers,
  certificates, clusters and cloud accounts, and no one owns an inventory.

Without the inventory, a migration is guesswork.

## How the repo addresses it

| Step | What happens |
| --- | --- |
| Discover | Collectors read code, TLS endpoints, LDAP, Kubernetes and AWS. They record metadata only (algorithm, key size, location), never key material. |
| Rank | A policy file scores each finding by risk, exposure and how long the data must stay secret. The same input always gives the same ranking. |
| Report | One report: a ranked backlog, quick wins, a separate signature and certificate track, and commitments. |
| Keep it fixed | A drift check in CI fails when new at-risk cryptography appears. |

A model is optional. It helps only where judgment is needed, and every step
works with it off.

## Prerequisites

- **Written authorisation** for every system in scope. Nothing else matters as much.
- **Read-only credentials** for the cluster and cloud account in scope.
- **Python 3.11 or later and uv.** Docker is needed only for the practice lab.
- **A model API key**, only when the model is on.

## How to use it

1. Run the lab first: `lab/up.sh`, then `pqc run` on the lab's engagement
   file. It gives a complete report on a synthetic estate.
2. Write an engagement file for the real estate: what is in scope, and what no
   tool can see (owner, data sensitivity, exposure).
3. `pqc validate` prints what a run would contact, and contacts nothing.
4. `pqc run` produces the inventory and the report.
5. Record decisions beside the engagement file: `accepted.yaml` for findings
   that need no action, `commitments.yaml` for an owner, a path and a date.
6. `pqc drift --accept` sets the baseline. CI guards it from then on.

## Phases

The [playbook](playbook.md) has the entry and exit criteria for each phase.

| Phase | Outcome |
| --- | --- |
| 1. Scope and authorise | A signed scope and an engagement file |
| 2. Discover | A complete inventory |
| 3. Enrich and rank | A ranked backlog that rests on facts, not defaults |
| 4. Plan | Every item has an owner, a path and a date |
| 5. Migrate | Changes made and verified, with the system still working |
| 6. Keep current | The drift check runs on every change |

Order of work inside the plan: hybrid key exchange on internet-facing
connections first, because it is cheap and stops the recording risk. Then
library upgrades. Then signatures and certificates, as a slower track. Press
suppliers for dates in parallel, from the first week.

## Who adds what

| Who | What they add |
| --- | --- |
| Consultants and forward-deployed teams | A repeatable engagement, using the [engagement kit](engagement-kit.md) instead of a blank page |
| Engineers | A collector for a surface not covered yet (the `pqc-add-collector` skill guides it), and more detection rules |
| Security and risk owners | A policy file tuned to their own standard and risk appetite |
| Asset owners | The facts no tool can see, and the commitments |
| Leadership | Sponsorship, and the decisions in the [leadership brief](leadership-brief.md) |

## What it does not do

It does not change any system: people make the changes. It has no collector
for hardware or data at rest. The [blueprint index](README.md) lists the limits.
