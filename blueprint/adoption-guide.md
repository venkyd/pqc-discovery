# From the lab to an estate

The lab proves the tool works on targets built for it. This guide covers what
changes when the targets are real: who must agree, what access to ask for, the
order to roll out in, and what to expect with the model off.

## Fast start

The shortest credible path, for a team that must show progress quickly.

1. Scope the internet-facing endpoints and the main repositories only, and
   get that signed.
2. Run `pqc validate`, then `pqc run` with `--only code` and `--no-model`,
   then the network endpoints.
3. Read the coverage table, then run the `internet-classical-kex` query.
4. Enable a hybrid group on those endpoints where the server library allows
   it, and run again to confirm.
5. Run `pqc drift --accept`, commit the baseline, and copy
   `.github/workflows/discover.yml`.
6. Send the supplier questions from the vendor neutrality document.

Going fast, two things are still not skipped: the written authorisation and
the coverage table.

## Authorisation

Get written sign-off for every target before the first run, from the person
who can authorise examining it. Run `pqc validate` on the engagement file and
attach its output: it lists every target in scope and contacts nothing, so the
sign-off and the run cover the same list. With a cluster in scope a run also
pulls each pod's image from its registry to read the libraries inside;
validate says so, but cannot name the registries without contacting the
cluster.

The collectors enforce the scope in code. A target that is not in the
engagement file is refused, not skipped quietly. A system the client does not
own, such as a supplier's service, does not go in scope; it goes on the
supplier list instead.

## Read-only credentials

Ask for the least access that lets each collector read metadata. No collector
needs write access, and none records key material.

| Collector | What it reads | Least privilege | What it never reads |
| --- | --- | --- | --- |
| `code` | Files in the checked-out repositories listed in scope | Read access to a checkout | Anything outside those directories |
| `tls` | The handshake and certificate chain of each listed endpoint | Network reach to the port | Application data |
| `ldap` | The handshake and certificate of each listed directory port | Network reach to the port; no bind | Directory entries |
| `k8s` | TLS secrets' certificates, ingresses, cert-manager resources, pod image names, the service-account signing keys' public part | `get` and `list` on secrets, pods, ingresses and cert-manager resources in the listed namespaces; cluster-wide read of cluster issuers and the signing keys' public part | Other namespaces' resources |
| `aws` | Key specs and usage of customer-managed KMS keys, ACM certificate metadata, load balancer listener policies | A role limited to `sts:GetCallerIdentity`, `kms:ListKeys`, `kms:ListAliases`, `kms:DescribeKey`, `acm:ListCertificates`, `acm:DescribeCertificate`, `elasticloadbalancing:DescribeLoadBalancers`, `elasticloadbalancing:DescribeListeners` | Key material, certificate bodies, data; any other account |

The AWS collector is reached through a named profile, never through keys in
the engagement file. Before it reads anything it checks that the credentials
belong to the account the engagement names, and it can issue only the calls
listed above. It talks to AWS's own endpoints: an endpoint override in the
environment or the profile is ignored. If one service may not be read, the
others still are, and the surface is reported failed. The lab uses a local emulator and no AWS account.

The Kubernetes credential deserves care. Reading a certificate out of a secret
needs `get` on secrets, and that permission returns the whole Secret object,
private key included. The tool extracts and records only the certificate, but
the credential itself can read the keys. So grant it per namespace: a
namespaced Role in each listed namespace, plus a small ClusterRole for the two
cluster-scoped reads. The lab's role in `lab/k8s/manifests.yaml` shows the
resources and verbs, but it is bound cluster-wide for convenience; do not copy
that binding to a real cluster.

The Kubernetes collector uses the kubeconfig, context and namespaces named in
the engagement file and never the current context. To inspect
libraries inside images, the collector pulls image contents from the registry.

## Rollout order

1. Start with `code` and `tls`. They need the least access and find the
   highest-ranked items.
2. Make the first run with `pqc run ENGAGEMENT --no-model`, so nothing leaves
   the network while the scope is still being checked.
3. Add `ldap` and `k8s` once the first results have been read.
4. Take one engagement at a time. A second unit or platform gets its own
   engagement file, not a longer scope.

## Your own policy profile

The stock profile is `policy/nist.yaml`. To change a rule or a weight, copy it
into a `policy` folder beside your engagement file under a name of your own
(`house.yaml` with `profile: house`), give it a `version`, and name it as
`policy_profile` in the engagement file. A file that takes a stock profile's
name is refused, so a run under your rules never reads as a stock run; the
report and `pqc validate` say where the profile came from.

To require AES-256, add this rule above the stock AES rule:

    - id: house/aes-256-required
      algorithms: [AES]
      max_key_size: 255
      quantum_risk: weakened

Every run records the profile, its version and a digest of the file in
`run.json`, the report and the CBOM. When a ranking moves, the drift check says
whether the policy changed since the baseline. Change the `version` whenever
you change the file.

## Installing without a checkout

The policy, scan rules and skills ship inside the package, so the tool runs
from any folder once installed from a wheel. Paths in the engagement file are
still read relative to the folder you run from. Semgrep is found beside the interpreter.
Install with the versions in this repo's lock file; a plain install takes
Semgrep's own pins, which include two packages with published advisories.

## When the model is off

With `model_mode: off`, or `--no-model`, the run is still complete.

| Still works | Lost |
| --- | --- |
| Discovery, classification and the CBOM | Triage of hits the scanner could not classify |
| Scores and the ranked report | Owners, data class and shelf life read from repositories |
| Issue drafts | The narrative summary |
| The drift check | |

Make up for it by hand: declare exposure in the engagement file, read the
"Needs triage" items yourself, and take owners from CODEOWNERS or the service
catalogue. Rankings that rest on defaults are marked as assumed.

## What leaves the network

- **Model on:** the file contents the skills read, and finding metadata, go to
  the model provider.
- **Image inspection:** image contents come from the registry to the machine
  running the tool.
- **Nothing else.** With the model off and no cluster in scope, a run contacts
  only the listed targets.

## Where client data lives

This repo holds the tool, the method and the lab. A client's engagement file,
outputs and baseline belong in the client's own repository or a private
engagement repository, never here.

## Known limits

- **Listener key exchange is inferred, not observed.** An AWS listener's
  security policy says what it offers. What clients negotiate, and what happens
  between the load balancer and its targets, is not seen. A listener that
  offers hybrid key exchange scores zero even though it still accepts classical
  clients. A policy name the tool does not recognise, including the CNSA 2.0
  interop policies, is reported as unknown.
- **A policy file kept outside the repo must list every risk.** A profile
  written before a risk category was added (`adequate` is the newest) is
  refused until it gives that category a weight.
- **Commitments are reported, not enforced.** An overdue commitment appears in
  the report and the run's notes; it does not fail a run or the drift check.
- **Scanner ignores.** Semgrep skips some paths by default, and any listed in a
  `.semgrepignore` file. The run reports how many source files were not
  scanned, and the drift check lists them as not fully examined.
- **PEM certificates only.** In repositories, certificate files are read as
  PEM. A DER-encoded `.crt` or `.cer` file yields no finding and no note.
- **One context per cluster target.** Each cluster entry names one kubeconfig
  context; a second cluster is a second entry.
- **Three languages.** The code rules cover Python, JavaScript and Go.
- **One cloud provider.** The cloud collector reads AWS only, and only KMS,
  ACM and load balancer listeners.
- **Hash findings need a person.** A pattern cannot tell an MD5 signature from
  an MD5 cache key, so every use is reported at medium confidence. Accept the
  harmless ones with a reason; see the engagement kit.
- **Weak-cryptography rules cover the common forms only.** Not seen: a hash
  passed by reference (as the digest of an HMAC), HMAC with MD5 or SHA-1, the
  Web Crypto API, and an algorithm name held in a variable.
- **Pinned lists are judged by their first entry.** A weaker entry later in
  an nginx or SSH list is named in the evidence and not scored. A Go curve
  list is flagged only when written out in the code; one held in a variable
  is not seen.
- **No hardware or data at rest.** See the blueprint's README.
