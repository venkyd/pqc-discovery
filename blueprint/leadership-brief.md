# Leadership brief

For the executive who sponsors the work. It says why this is on the agenda,
which decisions cannot be delegated, and what to ask for.

## Why now

The standards exist and the dates are set. NIST published the post-quantum
standards in August 2024 (FIPS 203, 204 and 205). NIST IR 8547, final in
October 2026, deprecates classical public-key algorithms after 2030 and
disallows them after 2035, with earlier dates for high-value federal systems.
It implements the federal policy in Executive Order 14412 of 22 June 2026.

On 2 December 2026, ONCD, NSA and CISA said in a joint statement that AI
companies had disclosed discoveries affecting some cryptography in use. They
assessed no immediate and widespread threat, and said industry and government
should upgrade without delay. An NSA advisory with it told owners, operators
and vendors of national security systems to accelerate the move to PQC
immediately. The details behind the statement are not public, and this
blueprint does not guess at them.

The exposure has also already begun: encrypted traffic recorded today can be
decrypted once the key exchange protecting it is broken.

## Decisions only leadership can take

| Decision | Why it cannot be delegated | Playbook phase |
| --- | --- | --- |
| Name one accountable owner for the backlog | It spans security, platform, applications and procurement | 1. Scope and authorise |
| Authorise the scope in writing | The tool refuses anything not signed off | 1. Scope and authorise |
| Decide whether estate metadata may go to an external model | It sets what a run can produce | 1. Scope and authorise |
| Fund several years, not one project | Certificates, suppliers and hardware move on their own cycles | 4. Plan |
| Set the rule for accepting a risk, with an expiry | Otherwise the baseline fills with permanent exceptions | 4. Plan |
| Make a PQC roadmap a condition of purchase | It is the cheapest control available, and only procurement can enforce it | 4. Plan |
| Escalate to suppliers who do not answer | The slowest critical supplier sets the real date | 5. Migrate |
| Rank this against other change | Teams will not reprioritise on a security request alone | 5. Migrate |

## What to ask for each quarter

| Ask | Where the number comes from |
| --- | --- |
| Surfaces examined against the scope | The report's coverage table |
| Internet-exposed endpoints still on classical key exchange | The `internet-classical-kex` query |
| Classical certificates that outlive 2030 | The `long-lived-classical-certs` query |
| Owners with the most findings at risk | The `owners-by-risk` query |
| How many top items rest on assumed inputs | The report's "Assumed" column |
| What was accepted into the baseline, and why | The pull requests that changed it |
| Supplier attestations outstanding | Tracked by hand |

## What to expect

- **Years, not a quarter.** Certificates, suppliers and hardware each move on
  their own cycle.
- **Discovery is not migration.** An inventory changes nothing by itself.
- **A passing drift check is not safety.** It means nothing new was introduced
  since the baseline.
- **Standards will change again.** The aim is the ability to change algorithms,
  not one swap.

## First ninety days

1. An owner is named and the scope is signed.
2. A first run covers code and network endpoints.
3. Hybrid key exchange is on for the internet-exposed endpoints that support it.
4. A baseline is committed and the pull-request check is on.
5. The supplier questions have been sent.
