# What changes with the size of the organisation

The `tier` in the engagement file is `small`, `medium` or `large`. It selects
the guidance below. It never changes a score: the same finding ranks the same
in an estate of any size, because the policy file sets the ranking and the
tier is not an input to it.

| | Small | Medium | Large |
| --- | --- | --- | --- |
| Who this is | One or a few teams, one platform | Several teams, a shared platform and a directory | Business units, several platforms, regulated parts |
| Collectors | `code`, `tls` | `code`, `tls`, `ldap`, `k8s`, `aws` | All, one engagement per unit or platform |
| Engagement files | One | One per environment | One per business unit or platform, same policy profile |
| Model mode | On, unless a rule forbids it | On for code; off where data rules say | Decided per engagement by data classification; expect off in regulated units |
| Backlog owner | The engineering lead | Security architecture, with a named owner per team | A programme office; owners from CODEOWNERS or the service catalogue |
| Governance | Baseline changes reviewed in pull requests | Quarterly review; accepted risks recorded | Steering group; exceptions with an expiry; supplier attestations tracked |
| Drift check | Pull-request check on the main repositories | Pull-request check everywhere, nightly run | Nightly per engagement, issues routed to the owning team |
| Scope and authorise | One sign-off | Sign-off per environment owner | Sign-off per unit; legal and procurement for supplier systems |
| Discover | Days | Weeks | A quarter, unit by unit |
| Enrich and rank | Fill exposure by hand | Model for repositories, owners confirm | Ranking per engagement, then a roll-up of the top items |
| Plan | One phase list | Phases per team | Phases per unit, shared platform work first |
| Migrate | Configuration and library upgrades | Plus certificate automation | Plus supplier and hardware timelines |
| Keep current | The pull-request check | Plus the nightly run | Plus periodic re-scoping |

The durations are orders of magnitude for planning, not measurements. The lab
is far smaller than any real estate and says nothing about elapsed time.

## The lab's two engagements

The repo carries two engagement files over the same lab, to show that one
engine serves differently shaped estates.

- `engagements/lab/engagement.yaml` is shaped like a small estate with
  everything on: four repositories, two endpoints, a directory and a cluster,
  with the model on.
- `engagements/lab-perimeter/engagement.yaml` is shaped like a medium estate
  whose data rules forbid an external model: network perimeter only, model off,
  and the directory declared internal. The directory's certificate ranks lower
  here than in the first engagement, because its declared exposure differs.

Neither needed a change to the engine.
