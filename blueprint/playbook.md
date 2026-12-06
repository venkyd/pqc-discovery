# Playbook

Two dates set the pace. NIST IR 8547, final in October 2026, sets out the
transition: classical
public-key algorithms (RSA, elliptic-curve and Diffie-Hellman) are deprecated
after 2030 and disallowed after 2035. The replacements are standards already:
FIPS 203 (ML-KEM) for key establishment, FIPS 204 (ML-DSA) and FIPS 205
(SLH-DSA) for signatures.

On 2 December 2026, ONCD, NSA and CISA said in a joint statement that AI
companies had disclosed discoveries affecting some cryptography in use. They
assessed no immediate and widespread threat, and said industry and government
should upgrade without delay. An NSA advisory with it told owners, operators
and vendors of national security systems to accelerate the move to PQC
immediately. The details are not public.

Key exchange comes first. Traffic protected by a classical key exchange can be
recorded today and decrypted once a large quantum computer exists (harvest now,
decrypt later), so that exposure has already started. A classical signature is
only at risk once such a computer exists. The policy file reflects this: `hndl`
carries the highest weight, `signature` the next.

The work runs in six phases. Each has an entry condition, the work, and an exit
condition. Do not start a phase whose entry condition is not met: a run over an
unsigned scope, or a plan made from an incomplete run, has to be redone.

## 1. Scope and authorise

**Entry:** A sponsor, and a named owner for the backlog that will come out.

**Do:** Write the engagement file with the `pqc-engagement` skill. List every
target: repositories, endpoints, directory servers, clusters. Get written
sign-off for each target from the person who can authorise examining it. Decide
`model_mode`, which depends on whether estate metadata may go to an external
model. Run `pqc validate` and attach its output to the sign-off, so that what
was authorised and what is in scope are the same list. With a cluster in
scope, a run also pulls pod images from their registries; the sign-off should
cover that.

**Exit:** A validated engagement file in which every target has an authoriser.

## 2. Discover

**Entry:** A signed-off scope and read-only credentials for it.

**Do:** Run `pqc run`. Read the coverage table in the report before anything
else. A surface that failed was not examined, so fix it and run again before
trusting the result.

**Exit:** Every surface was examined (`pqc run` exits 0) and the CBOM is written.

## 3. Enrich and rank

**Entry:** A complete run.

**Do:** Supply what cannot be observed. Exposure is declared in the engagement
file, because a probe cannot tell whether an endpoint faces the internet.
State the owner, data class, shelf life and changeability of each asset in the
engagement file's `assets` section; a declared value replaces a policy default.
Review the report's "Needs triage", "Resolved by triage" and "Dismissed by
triage" sections: a model proposed those, and a person confirms them. For the
top items, replace assumed inputs with real ones; the "Assumed" column says
which rankings rest on defaults.

**Exit:** A ranked backlog whose top items rest on no assumptions.

## 4. Plan

**Entry:** A ranked backlog with owners.

**Do:** Group the backlog by remediation pattern with the `pqc-migration-plan`
skill. Put hybrid key exchange on exposed endpoints first, and library upgrades
that block other work alongside it. Agree each phase with its owners. Record
each item's owner, remediation pattern and date in `commitments.yaml`. Take the
report's quick wins first, and plan the signature and certificate track on its
own timeline. Record
the accepted starting state with `pqc drift --accept` and commit the baseline.

**Exit:** A phased plan that each owner has agreed, a commitment for every item
in it, and a committed baseline.

### Migration order

The order follows the policy's risk weights. Inside each step, take the
high-value assets first.

1. `no_pqc_support`: library upgrades, because they block the rest.
2. `hndl` on internet-exposed endpoints: enable hybrid key exchange.
3. The remaining `hndl`.
4. Data at rest, planned by hand because the tool does not discover it.
5. `signature`, longest-lived certificates and keys first.
6. Supplier-controlled items run alongside from the first day.

## 5. Migrate

**Entry:** An agreed plan.

**Do:** Work the phases. After each change, run `pqc run` again and compare
with `pqc drift`. Accept the new state into the baseline in the same pull
request as the change, so the baseline always describes what was agreed.

A change of cryptography is finished when the system still does its job. For
each change, check four things before it is called done: the business function
works end to end; tenants and environments are still isolated from each other;
availability and latency are within their targets (hybrid key exchange makes
handshakes larger); and backup, restore and rollback still work with the new
keys and certificates.

**Exit:** Each phase's findings are gone from the backlog, or accepted with a
written reason.

## 6. Keep current

**Entry:** A committed baseline.

**Do:** Keep the pull-request check and the nightly run on. Review each
`needs-review` issue the nightly run opens. Run discovery again when the scope
changes: a new repository, endpoint or cluster.

**Exit:** This phase does not end. Its test is that new cryptography at risk
cannot merge unnoticed.
