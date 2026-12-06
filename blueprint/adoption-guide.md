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
attach its output: it lists every target a run would contact and contacts
nothing, so the sign-off and the run cover the same list.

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
| `k8s` | TLS secrets' certificates, ingresses, cert-manager resources, pod image names, the service-account signing keys' public part | `get` and `list` on those resources in the listed namespaces | Private keys; other namespaces |

The Kubernetes collector uses the kubeconfig, context and namespaces named in
the engagement file and never the current context. The lab's read-only role in
`lab/k8s/manifests.yaml` is a starting point for a real one. To inspect
libraries inside images, the collector pulls image contents from the registry.

## Rollout order

1. Start with `code` and `tls`. They need the least access and find the
   highest-ranked items.
2. Make the first run with `pqc run ENGAGEMENT --no-model`, so nothing leaves
   the network while the scope is still being checked.
3. Add `ldap` and `k8s` once the first results have been read.
4. Take one engagement at a time. A second unit or platform gets its own
   engagement file, not a longer scope.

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

- **Scanner ignores.** Semgrep skips some paths by default, and any listed in a
  `.semgrepignore` file. The run reports how many source files were not
  scanned, and the drift check lists them as not fully examined.
- **One context per cluster target.** Each cluster entry names one kubeconfig
  context; a second cluster is a second entry.
- **Three languages.** The code rules cover Python, JavaScript and Go.
- **No hardware, data at rest or cloud services.** See the blueprint's README.
