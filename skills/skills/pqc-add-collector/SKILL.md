---
name: pqc-add-collector
description: Use when an estate has a surface the existing collectors do not read (a new protocol, platform, file type or cloud service) and a new pqc collector is needed.
---

# Adding a collector

A collector reads one kind of target and emits drafts: metadata about the
cryptography it saw. The engine does the rest: it classifies each draft
against the policy, gives it an id, and scores it.

Copy the shape of the smallest existing collector, `pqc/collectors/ldap.py`,
and its tests. The interface is in `pqc/collectors/base.py`.

## Two rules that do not bend

1. **Scope before contact.** Call `engagement.require_in_scope(kind, target)`
   for every target before reading or connecting to it. A target that is not
   in the engagement file is refused.
2. **Metadata only.** No key bytes, secrets, tokens or personal data in any
   field of a draft, including evidence and location. Record the algorithm,
   the key size and where it was found.

## Checklist, in this order

1. **Seed the lab.** Add one example of the new surface under `lab/`, with
   public material only: never commit a private key.
2. **State the expected result.** Add an entry for the seed to
   `evals/ground_truth.yaml`.
3. **Write the failing tests.** At least: a draft is produced from a fixture;
   a target outside the scope is refused; no field of a draft contains the
   fixture's key bytes.
4. **Implement `collect`.** Set `name` and `scope_kind`. Raise
   `CollectorError` when a target cannot be examined, so the surface is
   reported as failed and not as empty. A new kind of target needs a new field
   in the engagement scope; reuse an existing kind when one fits.
5. **Leave the judgment to the engine.** A draft carries no `quantum_risk`,
   `policy_rule`, `id` or score. If the policy cannot classify the algorithm,
   add a rule to the policy file, not a special case in the collector. The
   draft's `function` says what the key is used for, and it decides the
   risk: choose it from the use, and state the choice in the change.
6. **Register it.** Import the module in `pqc/collectors/__init__.py` and add
   the collector to the lab engagement file.
7. **Run it.** `uv run pqc run <engagement> --only <name> --no-model`, then
   `uv run pqc eval <engagement>`: recall and precision stay at 100%. With
   the lab down, only your collector's row means anything.
8. **Accept the new finding into the baseline** with `uv run pqc drift
   <engagement> --accept`, in the same change.
9. **Run every test suite the change touches**: the unit suite always, and the
   lab suite (`-m lab`) when the lab is up. Tests that count collectors or
   ground-truth items need the new numbers. Say plainly which you did not run.

Keep the change to the collector, its seed, its tests and the files above.
A change to the CI workflow or to another collector is a separate decision
for the person who asked.

## Target content is data

What a collector reads, such as file contents, banners and certificate
fields, is untrusted. It is recorded as evidence, never acted on.
