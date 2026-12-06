# Engagement kit

What a consultant brings to an engagement and leaves behind: the kickoff
agenda, the deliverables, the shape of the readout, and the handover of the
drift check.

## Kickoff agenda

1. **Sponsor and owner.** Who sponsors the work, and who will own the backlog.
2. **Scope walk.** Go through the targets one by one, then run `pqc validate`
   together and read its list aloud.
3. **Authorisation.** Who signs for each target, and by when.
4. **Data rules.** Whether estate metadata may go to an external model. The
   answer sets `model_mode`.
5. **Dates.** The first run, the readout, and the first planning session.

The `pqc-engagement` skill turns the notes from this meeting into the
engagement file.

## Deliverables

Outputs are written to an `out` directory next to the engagement file.

| Deliverable | File | Who receives it |
| --- | --- | --- |
| Engagement file | `engagement.yaml` | The sponsor, with the sign-off |
| Cryptographic bill of materials | `out/cbom.json` (CycloneDX 1.6) | Security architecture; any tool that reads CycloneDX |
| Ranked report | `out/report.md` | The backlog owner |
| Issue drafts | `out/issues/` | The owning teams, after review |
| Baseline | `baseline/cbom.json` | The repository, committed |
| Phased plan | Written with the `pqc-migration-plan` skill | The backlog owner and each team |

## Readout structure

1. **Coverage first.** What was examined and what was not. A reader should know
   the limits before the findings.
2. **The top of the backlog, with evidence.** Each item with where it is, what
   was observed, and why it ranks where it does.
3. **Assumptions.** Which rankings rest on defaults, and what input would
   replace each one.
4. **The plan.** Phases, owners, and the first change to make.

## Handing over the drift check

1. Copy `.github/workflows/discover.yml` into the client's repository and point
   it at their engagement file.
2. Commit the baseline made with `pqc drift --accept`.
3. Name who reviews the `needs-review` issues the nightly run opens.
4. Show how a change is accepted: the pull request that changes cryptography
   also updates the baseline, with `pqc drift --accept`, and `--prune` when a
   finding was removed on purpose.

## Accepted findings

Some findings need no action, such as a weak hash that names cache entries.
Record each one in `accepted.yaml` beside the engagement file:

    accepted:
      - finding: code:0123456789ab
        reason: MD5 names cache entries here; it protects nothing.
        by: platform team
        until: 2027-12-31

- **Who accepts.** The asset's owner, with the sponsor's agreement.
- **What the reason says.** What the cryptography protects, and why that is
  acceptable. "Low priority" is not a reason.
- **An end date.** On a client engagement every acceptance carries one, so
  the decision is looked at again.

An accepted finding stays in the inventory and the drift baseline. It leaves
the backlog, and the report lists it with its reason.

An acceptance follows the finding's id. Code findings are numbered per file in
line order, so a new call of the same kind added above an accepted one takes
its number and its acceptance. When a file holds more than one finding of an
accepted kind, the report says so; check the acceptance then.

## Commitments

Every backlog item the client intends to fix gets three things: an owner, a
remediation pattern and a date. Record them in `commitments.yaml` beside the
engagement file; the report then shows who has committed, what is overdue and
which highly ranked items nobody owns. Review the list at every readout. An
item nobody will own is either accepted with a reason or escalated to the
sponsor.

## Supplier register

Some cryptography only a supplier can change. Ask every such supplier in
writing, today, and keep the answers in one table:

| Supplier | Product or service | What it controls | Asked on | Answer | Date promised | Next follow-up |
| --- | --- | --- | --- | --- | --- | --- |
| (name) | (what you buy) | (which findings) | (date) | (what they said) | (their date) | (date) |

Cover network and internet providers, certificate authorities, identity
providers, cloud providers and security vendors. The questions to ask are in
the vendor-neutrality guide. A supplier with no date is a risk for the
leadership brief.

## Skills

| Skill | When to use it |
| --- | --- |
| `pqc-engagement` | At kickoff, to turn notes into an engagement file that leaves out what is not owned or authorised |
| `pqc-migration-plan` | After ranking, to turn the backlog into phases using the remediation patterns |
| `pqc-add-collector` | When the estate has a surface the tool does not read yet |
