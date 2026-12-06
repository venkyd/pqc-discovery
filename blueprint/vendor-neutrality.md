# Staying vendor neutral

A migration that lasts years should not depend on one product. These are the
principles, how this repo applies them, and where it falls short.

## Principles

1. **Standards, not products.** The algorithms are the NIST standards.
2. **An open inventory format.** The CBOM is CycloneDX, and findings follow a
   published schema.
3. **Policy as data the client owns.** The classification rules and weights are
   one readable file.
4. **Replaceable collectors.** Any scanner can feed the engine if its output is
   mapped to the schema.
5. **An optional model.** Every run must be useful with the model off, and a
   model never sets a score or a risk category.
6. **The client owns the outputs.** The inventory and the baseline live in the
   client's repository.
7. **No algorithm hardcoded.** Hybrid during the transition, with the choice
   made by configuration.

## How this repo applies them

| Principle | Where |
| --- | --- |
| Standards | `policy/nist.yaml` cites FIPS 203, 204 and 205 |
| Open format | CycloneDX 1.6 output; `schema/finding.schema.json` |
| Policy as data | `policy/nist.yaml` holds every rule and weight |
| Replaceable collectors | The collector interface in `pqc/collectors/` |
| Optional model | `model_mode` in the engagement file; the `--no-model` flag of `pqc run` |
| Client-owned outputs | The committed baseline beside each engagement file |
| No hardcoded algorithm | The remediation patterns name configuration as the interim step |

## Where this repo is not neutral yet

- **The model steps run through one provider's agent SDK.** A replacement must
  return the same structured result, checked by the same code.
- **Code scanning uses Semgrep.** A replacement must produce findings in the
  same schema.
- **Image contents come from Syft.** The same condition applies.
- **Only the NIST profile exists.** Another profile is another policy file, but
  a stricter one may need a risk category the tool does not have.

## Evaluating a vendor tool

Each question has a yes or no answer.

- Does it export a CycloneDX CBOM?
- Is there evidence for every finding?
- Can it run without sending estate data outside?
- Can you read and edit the policy it applies?
- Does it use read-only credentials?
- Does it say which surfaces it does not cover?
- Can it show a hybrid key exchange being detected?
- Can you leave with your inventory and your record of accepted risks?

## Questions for every supplier

Ask in writing.

- Which products and versions are affected?
- Which algorithms and parameter sets will they use?
- Is hybrid supported?
- What dates are published, or is there a statement that there are none?
- What is the validation status of the cryptographic module?
- Is the move in place, or does it need a parallel deployment?
- What must our own clients and relying parties support first?
- What does it cost?

Record each answer and its date. Do not record a date the supplier has not
published.

## Contract points

These are points for counsel to draft. They are not legal advice.

- A commitment to a PQC roadmap.
- Notice when the roadmap changes.
- A cryptographic inventory or attestation for the product, on request.
- The upgrade included in support.
- An exit right if the dates are missed.

The `vendor-controlled` pattern in the remediation patterns covers what to do
in the meantime.

## Avoiding new lock-in

- Prefer the standard hybrid groups to a proprietary scheme.
- Keep keys and certificates portable across providers where the key service
  allows it.
- Apply one policy file across every cloud and platform.
- Do not let one product become the only place the inventory exists.
