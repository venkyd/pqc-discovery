# Security policy

## Reporting a vulnerability

Report it privately through GitHub: the repository's **Security** tab, then
**Report a vulnerability**. Please do not open a public issue or pull request
for a security problem.

Include what you ran, what happened and what you expected. Never include real
hostnames, findings, credentials or key material from a system you scanned;
describe the pattern instead.

This is a volunteer project with no guaranteed response time. Reports are
acknowledged as soon as a maintainer can read them.

## What counts

- A collector that reads, stores or prints key material or a secret.
- A collector that contacts something outside the engagement file's scope, or
  performs a write.
- Text from a scanned system or an input file that reaches a report, an issue
  draft or the terminal unescaped.
- A crafted repository or input file that makes a run hang, crash or execute
  code.

## Using the tool safely

- Scan only systems you own or are authorised in writing to scan.
- Use read-only credentials, and keep them out of the repository.
- The lab contains deliberately weak cryptography. Its certificates and keys
  are generated at start-up and are not secrets. Do not expose the lab to a
  network.
- Outputs under `engagements/*/out/` describe an estate's weaknesses. Treat
  them as sensitive; they are git-ignored for that reason.
