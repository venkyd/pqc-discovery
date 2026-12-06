# Worked example: a fictional enterprise

Meridian Health Mutual is fictional. It is a made-up health insurer, used here
to show how an organisation takes this repo from a first scan to a running
migration. Every number below is illustrative and not from a run; the only
measured results in this repo come from the lab.

## The company

- About 400 engineers in 30 teams. It sells health cover to 2 million members.
- A member portal and a claims API face the internet. Claims records must stay
  confidential for ten years.
- One AWS account per environment, one Kubernetes platform, a staff directory,
  and a claims engine bought from a supplier.
- The board asked one question: "Are we exposed, and what is the plan?" Nobody
  could answer, because nobody had a list.

It is a medium organisation in the terms of [Tiers](tiers.md).

## Phase 1. Scope and authorise (week 1)

The security architect ran the kickoff from the [engagement kit](engagement-kit.md).
Three decisions came out of it:

- **Scope:** production only, and only systems Meridian owns. The supplier's
  claims engine is out of scope for scanning and goes on the supplier register.
- **Model:** on for code, because the repositories hold no member data.
- **Sign-off:** the platform owner and the directory owner each signed for
  their part.

The result is one engagement file:

```yaml
name: meridian-prod
tier: medium
policy_profile: nist
model_mode: "on"
scope:
  repos:
    - ../meridian/portal
    - ../meridian/claims
    - ../meridian/platform
  tls:
    - "portal.meridian.example:443"
    - "claims.meridian.example:443"
  ldap:
    - "directory.meridian.example:636"
  kubernetes:
    - kubeconfig: ../meridian/readonly.kubeconfig
      context: prod
      namespaces: [portal, claims]
  aws:
    - account: "111122223333"
      region: eu-west-1
      profile: meridian-readonly
collectors: [code, tls, ldap, k8s, aws]
exposure:
  "tls/portal.meridian.example:443": internet
  "tls/claims.meridian.example:443": internet
  "ldap/directory.meridian.example:636": internal
assets:
  "repo/claims":
    owner: "@team-claims"
    data_class: customer
    shelf_life_years: 10
    changeability: own
  "repo/portal":
    owner: "@team-portal"
    data_class: customer
    shelf_life_years: 10
  "tls/portal.meridian.example:443":
    owner: "@team-platform"
    changeability: configuration
  "aws/111122223333/eu-west-1/elb":
    owner: "@team-platform"
    changeability: configuration
```

`pqc validate` printed every target a run would contact. The owners checked
that list against what they had signed.

## Phase 2. Discover (weeks 2 to 3)

One `pqc run` with read-only credentials. In this example it reports 212
findings from all 9 surfaces. The breakdown is what a medium estate tends to
show: most findings are certificates and library versions, and a handful are
the ones that matter.

## Phase 3. Enrich and rank (week 4)

The report's "Assumptions" section listed the rankings that rested on policy
defaults. Team leads replaced them with facts in the `assets` section above.
Two things changed as a result:

- The claims API moved to the top: internet-facing, ten-year data, classical
  key exchange.
- An internal test service dropped out of the top ten once its data was
  declared public.

## Phase 4. Plan (weeks 5 to 6)

The report split the work into two tracks.

- **Quick wins:** 9 findings were classical key exchange that a configuration
  change could fix, on the load balancers and the ingress.
- **Signatures, certificates and identity:** 61 findings, planned on its own
  timeline around certificate expiry and the directory.

One finding needed no action, and was accepted with a reason:

```yaml
accepted:
  - finding: code:0a1b2c3d4e5f
    reason: MD5 names cache entries in the portal; it protects nothing.
    by: security architecture
    until: 2027-12-31
```

Each owner then committed to a pattern and a date:

```yaml
commitments:
  - finding: aws:1f2e3d4c5b6a
    owner: "@team-platform"
    path: tls-key-exchange
    by: 2027-02-28
  - finding: tls:6a5b4c3d2e1f
    owner: "@team-platform"
    path: tls-key-exchange
    by: 2027-02-28
  - finding: code:9f8e7d6c5b4a
    owner: "@team-claims"
    path: code-key-generation
    by: 2027-06-30
  - finding: ldap:4d3c2b1a0f9e
    owner: directory team
    path: directory-trust
    by: 2027-12-15
```

The supplier of the claims engine was asked in writing for a date and entered
in the supplier register. `pqc drift --accept` recorded the starting state, and
the baseline was committed.

## Phase 5. Migrate (months 2 to 12)

| When | What | How it was verified |
| --- | --- | --- |
| Month 2 | Hybrid key exchange on the load balancers and ingress | Re-run: the findings are gone. Handshake latency and the oldest supported client were tested first. |
| Months 3 to 6 | Library upgrades, then key generation in the claims code | Re-run, plus the claims test suite and a restore from backup |
| Months 6 to 12 | Certificate automation; directory trust change | Re-run; every client that pins the directory certificate was listed and updated first |
| Open | The supplier's claims engine | Waiting on the supplier's date; reported to the sponsor each quarter |

Each change went through the four checks in the [playbook](playbook.md):
the function still works, tenants are still isolated, availability holds, and
recovery still works.

## Phase 6. Keep current (from month 2)

The drift check runs on every pull request and nightly. In month 4 it failed a
pull request that added a new RSA key in a batch job. The team changed the
code instead of accepting the finding, which is the check doing its job.

## What the board saw

| | Week 6 | Month 6 | Month 12 |
| --- | --- | --- | --- |
| Backlog items with an owner, a path and a date | 38% | 81% | 97% |
| Internet-facing key exchange still classical | 9 | 0 | 0 |
| Overdue commitments | 0 | 2 | 1 |
| Suppliers with a written date | 1 of 6 | 4 of 6 | 5 of 6 |

## What made it work

- **The list came first.** Six weeks from no inventory to a plan with owners.
- **Facts replaced defaults.** The ranking was argued about once, in week 4,
  and not again.
- **Easy and hard work were separated.** The recording risk on internet-facing
  traffic was closed in month 2, while certificates took the year.
- **Dates were written down.** An overdue commitment showed in every report.
- **Suppliers were asked early.** The one system Meridian could not change was
  visible to the sponsor from week 5.
