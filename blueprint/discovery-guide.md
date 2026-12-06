# Discovery guide

How to judge what needs finding, where it hides, and whether discovery is
complete. The tool does part of this. The guide is honest about the rest.

## What needs migrating

Anything that uses public-key cryptography to agree a key or to sign: RSA,
elliptic-curve and Diffie-Hellman. The risk categories in `policy/nist.yaml`
map to it as follows.

| Category | What it means | Example |
| --- | --- | --- |
| `hndl` | Classical key exchange or encryption | An endpoint negotiating X25519; RSA key generation in code |
| `signature` | Classical signing | An RSA certificate; a token signed with ES256 |
| `weakened` | A broken cipher or a weak hash | 3DES; RC4; MD5; SHA-1 |
| `pre_standard` | A draft that came before the final PQC standards | Kyber768; the TLS group X25519Kyber768Draft00 |
| `no_pqc_support` | A library that cannot do PQC at all | OpenSSL before 3.5; Go before 1.24 |

AES is classified `adequate` at every key size: NIST places AES-128 in its
lowest security category and does not ask for symmetric keys to be doubled. An
organisation that requires AES-256 says so in its own policy profile (see the
adoption guide). Findings classified `adequate`, `hybrid` or `pqc` score zero
and need no action. Modern hashes are not findings.

There are two clocks. Traffic under a classical key exchange can be recorded
today and decrypted later, so that exposure has already begun. A signature is
at risk only once a break exists. That is why `hndl` outranks `signature`.

## Two directions

**Top-down.** Start from the services and data that must stay secret longest.
List what protects them, and put those targets in the engagement scope first.
This gives the high-value tier quickly.

**Bottom-up.** Run every collector the scope allows. This finds what nobody
knew about.

Do both. Top-down alone misses the forgotten service; bottom-up alone buries
the important one in the list.

## Surfaces and collectors

| Surface | What to look for | Covered by | Gap |
| --- | --- | --- | --- |
| Source code and dependencies | Crypto API calls, hardcoded algorithms, library versions | The `code` collector and the rules for Python, JavaScript and Go, including weak hashes and ciphers; settings that pin key exchange to classical groups (nginx curve lists, SSH key-exchange lists, Go curve lists and its hybrid switch) | Other languages; paths the scanner skips are listed as not fully examined; ECB mode and TLS protocol versions; AES-128 in Python and Go; other servers' configuration formats |
| Network endpoints | Negotiated key exchange group, certificate chain | The `tls` collector | The probe needs OpenSSL 3.5 or later to see hybrid groups |
| Directory | LDAPS and StartTLS certificates, clients that pin them | The `ldap` collector | Certificate authority configuration and templates are not read |
| Kubernetes | TLS secrets, issuers, the service-account signing key, image contents | The `k8s` collector | Service mesh configuration |
| Keys, HSMs and key services | Key types, wrapping keys, rotation | None | Inventory by hand from the key service's own export |
| Data at rest | Encrypted stores and backups, how data keys are wrapped | None | Plan by hand from storage and backup configuration |
| Cloud provider services | Key service, certificate service, load balancer TLS policy | The `aws` collector: customer-managed asymmetric KMS keys, ACM certificates, and Application and Network Load Balancer listener policies | Other providers; CloudFront, API Gateway and Classic Load Balancers; symmetric keys are left out as not at risk; a listener's key exchange is inferred from its policy name, not observed; a KMS key whose key policy denies the role is noted and left out; a certificate key type newer than the installed SDK is not listed |
| Mainframe, payment hardware, devices | Firmware and platform cryptography | None | The platform vendor's own discovery tool, brought in as a collector |
| Suppliers | Cryptography inside products and services you do not run | None | Attestations, tracked by hand |

## Where cryptography lives

This is a scoping checklist: places to ask about when writing the scope. It is
not a claim that the tool covers them; the table above says what it covers.

| Environment | Places to ask about |
| --- | --- |
| On-premises | Load balancers, web servers, internal certificate authorities, SSH keys, VPN tunnels, database encryption, keystores, backups |
| Public cloud | The key service, the certificate service, load balancer and edge TLS policies, customer-managed keys, workload identity keys, VPN. Name the provider's own services in the engagement notes |
| Directory and identity | Directory server certificates, certificate templates, certificate-based logon, federation signing certificates, application trust stores |
| Kubernetes | Cluster PKI, the service-account signing key, ingress secrets, issuers, the mesh, secrets encryption, image signing, libraries inside images |
| Build and release | Package signing, image signing, update signing |

## What every finding must carry

From the schema, every finding has evidence, a confidence and the policy rule
that classified it.

For ranking it carries an owner, a data class, a shelf life, an exposure and a
changeability. Any of these may be unknown; the ranking then uses a default and
lists the input as assumed.

For the plan, each finding needs a migration path and a retirement date. These
are held in the plan, not in the finding. A finding without an owner, a path
and a date is not planned.

## Judging completeness

- `pqc run` exits 0 only when every surface was examined.
- Read the coverage table before the ranking.
- Report the scope listed against the scope examined, and count what is unknown.
- Recall and precision from `pqc eval` describe the lab, not an estate. The
  lab has ground truth; an estate does not.
- Discovery is repeated, not finished. The drift check is what keeps it true.

## Common mistakes

- Flagging symmetric encryption and hashes that are not at risk.
- Trusting a probe that cannot offer a hybrid group, and so reports a hybrid
  endpoint as classical.
- Assuming exposure. It must be declared in the engagement file.
- Scanning production only.
- Counting certificates without asking what depends on them. `pqc graph` with
  the `depends-on` query answers that.
- Treating the first inventory as final.
