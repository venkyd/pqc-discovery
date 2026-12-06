# Step 7: Weak Cryptography, Pinned Configuration, Pre-standard Names, Accepted Findings — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close four gaps found by comparing this project with the `quantum-safe` skill (github.com/DrCintas/quantum-safe, MIT): the code collector reports weak hashes and ciphers, configuration that pins key exchange to classical groups, and pre-standard PQC names; and a person can accept a finding with a recorded reason so it leaves the backlog.

**Architecture:** New Semgrep rules and one new pure-Python scan (`scan_config_files`) inside the existing code collector; three new policy rules and one new risk category (`pre_standard`); a new module `pqc/accept.py` that reads `accepted.yaml` beside the engagement file and marks findings, which the report then lists apart from the backlog. No new collector, no new scope kind.

**Tech Stack:** Python 3.12, pydantic, Semgrep (already a dependency), PyYAML, pytest. Run everything with `export VIRTUAL_ENV=` first, then `uv run …`.

**Spec:** There is no separate spec for step 7. The authority is this Goal, the "What the check found" section below, and the conventions of `docs/superpowers/specs/2026-12-05-pqc-discovery-accelerator-design.md` (finding schema, metadata only, deterministic engine).

## What the check found (items 1–4)

| Item | Today | Gap |
| --- | --- | --- |
| 1. Broken-today cryptography | Five Semgrep rules: RSA key generation (Python, Go), dynamic crypto import, two JWT rules. Policy rule `nist/weak-symmetric` covers AES, DES, 3DES at 255 bits or fewer. | No rule emits `weakened`. MD5, SHA-1 and RC4 are not in the policy at all. |
| 2. Pinned configuration | The code collector reads source files, certificate files and `go.mod`. | It reads no configuration: nginx `ssl_ecdh_curve`, SSH `KexAlgorithms`, Go `CurvePreferences` and `tlsmlkem=0` are all invisible. |
| 3. Pre-standard PQC names | Kyber, Dilithium, SPHINCS+ and `X25519Kyber768Draft00` appear nowhere. They are not counted as safe. | They fall to `nist/unmatched` and the report says "Could not be classified", which is wrong: the algorithm is known and the action is to move to the final standard. |
| 4. Accepted findings | `pqc drift --accept` records a baseline. | There is no way to say "this finding is accepted, because …". Every accepted risk stays in the backlog forever. |

Deliberately not in this step: ECB mode and TLS protocol versions (not an algorithm fact in the finding model), AES-128 in Python and Go (the key size is not visible to a pattern), a dependency name table, an SSH network collector, and a second policy profile.

## Global Constraints

- Synthetic targets only. The lab seeds added here are source and configuration files in `lab/repos/`; nothing new is contacted.
- Metadata only. Evidence never quotes a source or configuration line. A name taken from a configuration file is used only when it matches `[A-Za-z0-9_.@+-]{1,60}`; otherwise the algorithm is `unknown`.
- Environment files (`.env` and the like) are never read.
- Text from `accepted.yaml` is outside text: it is validated as one printable line and escaped with `report.inert` wherever it is printed.
- An accepted finding stays in `findings.json`, the CBOM, the graph, the drift baseline and `pqc eval`. Acceptance changes only the backlog, the issue drafts and the report.
- The finding id formula does not change. Existing ids, the `lab-perimeter` baseline and existing ground-truth items stay as they are.
- `pqc/drift.py` `FAILING_RISKS` stays `("hndl", "signature")`.
- No code or text is copied from `quantum-safe`; rules are written for this project. The README credits it as related work.
- Commit messages carry no AI attribution lines.
- Do not merge to `master` or push without the user's explicit confirmation.

## Review Focus

1. **A non-security MD5 or SHA-1 use (a cache key, a checksum).** Expected: it is reported at medium confidence, and accepting it with a reason removes it from the backlog and issue drafts while it stays in the inventory.
2. **Hostile text in a configuration file** (control characters, markup, a very long token, a `ssl_ecdh_curve` list of thousands of entries). Expected: no such text reaches an algorithm name, a location or evidence; the finding is `unknown` at low confidence.
3. **Large, binary, symlinked or unreadable configuration files, and `.env` files.** Expected: skipped without an error; `.env` never opened.
4. **`KexAlgorithms` with a `+`, `-` or `^` prefix, and directives inside comments.** Expected: `+` and `-` are not pinned lists and yield nothing; `^` is read as a list; a commented directive yields nothing.
5. **`accepted.yaml` problems:** an id the run did not find, an expired `until`, a duplicate id, a reason with a newline or markup, a run with `--only`. Expected: unmatched ids are noted only for collectors that ran; an expired acceptance puts the finding back with a note; duplicates and multi-line text are rejected before anything is contacted.
6. **An accepted finding must not vanish.** Expected: same CBOM component, same drift result, same `pqc eval` score with and without `accepted.yaml`.

---

### Task 1: Policy rules for broken ciphers and weak hashes

**Files:**
- Modify: `policy/nist.yaml` (the `rules:` list, before `nist/weak-symmetric`)
- Test: `tests/test_policy.py`

**Interfaces:**
- Consumes: `Policy.classify(algorithm, function, key_size) -> (risk, rule_id)`.
- Produces: algorithm names `MD5`, `SHA-1`, `RC4`, `DES`, `3DES` with functions `hash` and `symmetric` classify as `weakened`. Tasks 3 and 6 rely on these names.

- [ ] **Step 1: Write the failing tests**

Append to `tests/test_policy.py`:

```python
@pytest.mark.parametrize(
    "algorithm,function,key_size,rule",
    [("MD5", "hash", None, "nist/weak-hash"),
     ("SHA-1", "hash", None, "nist/weak-hash"),
     ("sha1", "hash", None, "nist/weak-hash"),
     ("RC4", "symmetric", None, "nist/broken-symmetric"),
     ("3DES", "symmetric", 168, "nist/broken-symmetric"),
     ("DES", "symmetric", 56, "nist/broken-symmetric"),
     ("AES", "symmetric", 128, "nist/weak-symmetric")],
)
def test_broken_ciphers_and_weak_hashes_are_weakened(nist, algorithm, function, key_size, rule):
    assert nist.classify(algorithm, function, key_size) == ("weakened", rule)


def test_strong_hashes_are_not_findings_of_the_policy(nist):
    assert nist.classify("SHA-256", "hash", None) == ("unknown", "nist/unmatched")
```

- [ ] **Step 2: Run them and see them fail**

Run: `uv run pytest tests/test_policy.py -q -k "broken_ciphers or strong_hashes"`
Expected: 6 failed (`("unknown", "nist/unmatched")` or `nist/weak-symmetric` instead of the new rules), 2 passed.

- [ ] **Step 3: Add the rules**

In `policy/nist.yaml`, insert before the `nist/weak-symmetric` rule:

```yaml
  # Broken today, whatever the key size.
  - id: nist/broken-symmetric
    algorithms: [RC4, DES, 3DES]
    functions: [symmetric]
    quantum_risk: weakened

  # Collisions are practical for MD5 and SHA-1; a quantum computer weakens
  # them further.
  - id: nist/weak-hash
    algorithms: [MD5, SHA-1, SHA1]
    functions: [hash]
    quantum_risk: weakened

```

- [ ] **Step 4: Run the whole suite**

Run: `uv run pytest -q`
Expected: all pass (729 before this task, plus 8).

- [ ] **Step 5: Commit**

```bash
git add policy/nist.yaml tests/test_policy.py
git commit -m "Policy: RC4, DES, 3DES, MD5 and SHA-1 are weakened"
```

---

### Task 2: A `pre_standard` risk category

**Files:**
- Modify: `pqc/finding.py` (`QuantumRisk`), `schema/finding.schema.json` (regenerated), `policy/nist.yaml` (one rule, one weight), `pqc/report.py` (`RISK_LABEL`, `NEXT_STEP`), `tests/test_scoring.py:188` (the inline policy's `risk_weight`), `blueprint/discovery-guide.md`, `blueprint/remediation-patterns.md`
- Test: `tests/test_policy.py`, `tests/test_report.py`

**Interfaces:**
- Produces: `QuantumRisk` gains `"pre_standard"`; policy rule id `nist/pre-standard-pqc`; `risk_weight.pre_standard: 30`. Task 4 emits `X25519Kyber768Draft00`, which this rule classifies.

- [ ] **Step 1: Write the failing tests**

Append to `tests/test_policy.py`:

```python
@pytest.mark.parametrize(
    "algorithm,function",
    [("Kyber768", "key_exchange"), ("X25519Kyber768Draft00", "key_exchange"),
     ("Dilithium3", "signature"), ("SPHINCS+", "signature"), ("kyber", "unknown")],
)
def test_draft_pqc_names_are_pre_standard(nist, algorithm, function):
    assert nist.classify(algorithm, function, None) == ("pre_standard", "nist/pre-standard-pqc")
```

Append to `tests/test_report.py`:

```python
def draft_kyber():
    return finding_dict(
        location="tls/c:443/key-exchange", function="key_exchange",
        algorithm="X25519Kyber768Draft00", key_size=None, quantum_risk="pre_standard",
        policy_rule="nist/pre-standard-pqc", asset_type="tls_endpoint",
        enrichment={"exposure": "internet"},
    )


def test_a_pre_standard_algorithm_needs_action_and_says_what():
    findings = scored(draft_kyber(), kex())
    assert [f.score for f in backlog(findings)] == [100.0, 30.0]
    text = report(findings)
    assert "| Pre-standard PQC (a draft of ML-KEM, ML-DSA or SLH-DSA) | 1 |" in text
    (issue,) = [body for name, body in draft_issues(findings).items() if name.startswith("02-")]
    assert "final standard" in issue
```

- [ ] **Step 2: Run them and see them fail**

Run: `uv run pytest tests/test_policy.py tests/test_report.py -q -k "pre_standard"`
Expected: FAIL — the policy returns `("unknown", "nist/unmatched")`, and the finding is rejected with a validation error for `quantum_risk`.

- [ ] **Step 3: Add the category**

In `pqc/finding.py`:

```python
QuantumRisk = Literal[
    "hndl", "signature", "weakened", "pre_standard", "hybrid", "pqc",
    "no_pqc_support", "pqc_ready", "unknown",
]
```

Regenerate the schema: `uv run python -m pqc.finding > schema/finding.schema.json`

In `policy/nist.yaml`, insert after the `nist/pqc-signature` rule:

```yaml
  # Drafts that came before the final standards. They do not interoperate
  # with ML-KEM, ML-DSA or SLH-DSA, and libraries are removing them.
  - id: nist/pre-standard-pqc
    algorithms:
      [Kyber, Kyber512, Kyber768, Kyber1024, X25519Kyber768Draft00,
       SecP256r1Kyber768Draft00, Dilithium, Dilithium2, Dilithium3, Dilithium5,
       SPHINCS+]
    quantum_risk: pre_standard
```

and in `scoring.risk_weight`, after `weakened: 40`:

```yaml
    pre_standard: 30
```

In `pqc/report.py`, add to `RISK_LABEL` after the `weakened` entry:

```python
    "pre_standard": "Pre-standard PQC (a draft of ML-KEM, ML-DSA or SLH-DSA)",
```

and to `NEXT_STEP` after the `weakened` entry:

```python
    "pre_standard": "Move to the final standard (ML-KEM, ML-DSA or SLH-DSA). The draft "
                    "does not interoperate with it and libraries are removing it.",
```

In `tests/test_scoring.py` line 188, add `pre_standard: 30` to the inline `risk_weight` mapping (the policy loader requires a weight for every category).

In `blueprint/discovery-guide.md`, add a row after the `weakened` row of the category table:

```markdown
| `pre_standard` | A draft that came before the final PQC standards | Kyber768; the TLS group X25519Kyber768Draft00 |
```

In `blueprint/remediation-patterns.md`, add a row after the `weakened` row of "Which pattern for which finding":

```markdown
| `pre_standard` | `library-upgrade` |
```

- [ ] **Step 4: Run the whole suite**

Run: `uv run pytest -q`
Expected: all pass. `tests/test_finding.py::test_schema_file_is_current` and `tests/test_blueprint.py::test_every_risk_that_scores_maps_to_a_pattern` are the two that catch a missed file.

- [ ] **Step 5: Commit**

```bash
git add pqc/finding.py schema/finding.schema.json policy/nist.yaml pqc/report.py tests blueprint
git commit -m "Add the pre_standard category for draft Kyber, Dilithium and SPHINCS+"
```

---

### Task 3: Semgrep rules for weak hashes, broken ciphers and pinned Go curves

**Files:**
- Modify: `rules/python.yaml`, `rules/javascript.yaml`, `rules/go.yaml` (append rules)
- Test: `tests/test_code_collector.py`

**Interfaces:**
- Consumes: `code.run_semgrep(repo) -> dict`, `code.parse_semgrep(output, repo) -> list[dict]`; a rule's `metadata.pqc` needs `slug`, `algorithm`, `function`, `confidence`; a key size travels in the message as `[key_size=N]`.
- Produces: slugs `md5-hash`, `sha1-hash`, `des-cipher`, `3des-cipher`, `rc4-cipher`, `aes-128-cipher`, `tls-groups-pinned`. Each algorithm has its own slug so that adding an MD5 call does not renumber the SHA-1 findings in the same file.

These rules were tried on the sample files below before this plan was written; the expected output in Step 1 is what Semgrep returned.

- [ ] **Step 1: Write the failing test**

Append to `tests/test_code_collector.py`:

```python
WEAK_PY = '''import hashlib
from Crypto.Cipher import DES3, ARC4
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import algorithms

def f(b, k):
    hashlib.md5(b).hexdigest()
    hashlib.sha1(b)
    hashlib.new("md5", b)
    hashlib.sha256(b)
    hashes.SHA1()
    hashes.SHA256()
    DES3.new(k, DES3.MODE_CBC)
    ARC4.new(k)
    algorithms.TripleDES(k)
    algorithms.AES(k)
'''
WEAK_JS = '''const crypto = require("crypto");
crypto.createHash("md5").update("x");
crypto.createHash("sha256");
crypto.createHmac("sha1", key);
crypto.createCipheriv("aes-128-cbc", key, iv);
crypto.createCipheriv("aes-256-gcm", key, iv);
crypto.createDecipheriv("des-ede3-cbc", key, iv);
crypto.createCipheriv("rc4", key, null);
'''
WEAK_GO = '''package main

import (
	"crypto/des"
	"crypto/md5"
	"crypto/rc4"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
)

func main() {
	_ = md5.Sum([]byte("x"))
	_ = sha1.New()
	_ = sha256.New()
	_, _ = des.NewTripleDESCipher(nil)
	_, _ = des.NewCipher(nil)
	_, _ = rc4.NewCipher(nil)
	_ = &tls.Config{MinVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}
	_ = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
	_ = &tls.Config{MinVersion: tls.VersionTLS13}
}
'''


@pytest.mark.semgrep
def test_weak_hashes_broken_ciphers_and_pinned_curves_are_found_and_strong_ones_are_not(tmp_path):
    repo = tmp_path / "svc"
    repo.mkdir()
    (repo / "a.py").write_text(WEAK_PY)
    (repo / "b.js").write_text(WEAK_JS)
    (repo / "c.go").write_text(WEAK_GO)
    drafts = code.parse_semgrep(code.run_semgrep(str(repo)), str(repo))
    found = {
        d["asset"]["location"].removeprefix("repo/svc/"): (
            d["crypto"]["function"], d["crypto"]["algorithm"], d["crypto"]["key_size"],
            d["confidence"])
        for d in drafts
    }
    assert found == {
        "a.py#md5-hash-1": ("hash", "MD5", None, "medium"),
        "a.py#md5-hash-2": ("hash", "MD5", None, "medium"),
        "a.py#sha1-hash-1": ("hash", "SHA-1", None, "medium"),
        "a.py#sha1-hash-2": ("hash", "SHA-1", None, "medium"),
        "a.py#3des-cipher-1": ("symmetric", "3DES", 168, "high"),
        "a.py#3des-cipher-2": ("symmetric", "3DES", 168, "high"),
        "a.py#rc4-cipher-1": ("symmetric", "RC4", None, "high"),
        "b.js#md5-hash-1": ("hash", "MD5", None, "medium"),
        "b.js#sha1-hash-1": ("hash", "SHA-1", None, "medium"),
        "b.js#aes-128-cipher-1": ("symmetric", "AES", 128, "high"),
        "b.js#3des-cipher-1": ("symmetric", "3DES", 168, "high"),
        "b.js#rc4-cipher-1": ("symmetric", "RC4", None, "high"),
        "c.go#md5-hash-1": ("hash", "MD5", None, "medium"),
        "c.go#sha1-hash-1": ("hash", "SHA-1", None, "medium"),
        "c.go#3des-cipher-1": ("symmetric", "3DES", 168, "high"),
        "c.go#des-cipher-1": ("symmetric", "DES", 56, "high"),
        "c.go#rc4-cipher-1": ("symmetric", "RC4", None, "high"),
        "c.go#tls-groups-pinned-1": ("key_exchange", "ECDH", None, "medium"),
    }
    assert all("md5(" not in d["evidence"] and "createHash" not in d["evidence"] for d in drafts)
```

- [ ] **Step 2: Run it and see it fail**

Run: `uv run pytest tests/test_code_collector.py -q -k weak_hashes`
Expected: FAIL — `found` is `{}`.

- [ ] **Step 3: Add the rules**

Append to `rules/python.yaml`:

```yaml

  # Hash rules are medium confidence: a pattern cannot tell a signature from a
  # cache key. A use that protects nothing is accepted with a reason.
  - id: pqc-python-md5-hash
    languages: [python]
    severity: WARNING
    message: "MD5 hash"
    pattern-either:
      - pattern: hashlib.md5(...)
      - pattern: hashlib.new("md5", ...)
      - pattern: cryptography.hazmat.primitives.hashes.MD5()
      - pattern: hashes.MD5()
    metadata:
      pqc: {slug: md5-hash, algorithm: MD5, function: hash, confidence: medium}

  - id: pqc-python-sha1-hash
    languages: [python]
    severity: WARNING
    message: "SHA-1 hash"
    pattern-either:
      - pattern: hashlib.sha1(...)
      - pattern: hashlib.new("sha1", ...)
      - pattern: cryptography.hazmat.primitives.hashes.SHA1()
      - pattern: hashes.SHA1()
    metadata:
      pqc: {slug: sha1-hash, algorithm: SHA-1, function: hash, confidence: medium}

  - id: pqc-python-3des-cipher
    languages: [python]
    severity: WARNING
    message: "Triple DES cipher [key_size=168]"
    pattern-either:
      - pattern: algorithms.TripleDES(...)
      - pattern: Crypto.Cipher.DES3.new(...)
      - pattern: DES3.new(...)
    metadata:
      pqc: {slug: 3des-cipher, algorithm: 3DES, function: symmetric, confidence: high}

  - id: pqc-python-rc4-cipher
    languages: [python]
    severity: WARNING
    message: "RC4 cipher"
    pattern-either:
      - pattern: algorithms.ARC4(...)
      - pattern: Crypto.Cipher.ARC4.new(...)
      - pattern: ARC4.new(...)
    metadata:
      pqc: {slug: rc4-cipher, algorithm: RC4, function: symmetric, confidence: high}
```

Append to `rules/javascript.yaml`:

```yaml

  - id: pqc-js-md5-hash
    languages: [javascript, typescript]
    severity: WARNING
    message: "MD5 hash"
    pattern-either:
      - pattern: $C.createHash("md5", ...)
      - pattern: $C.createHmac("md5", ...)
    metadata:
      pqc: {slug: md5-hash, algorithm: MD5, function: hash, confidence: medium}

  - id: pqc-js-sha1-hash
    languages: [javascript, typescript]
    severity: WARNING
    message: "SHA-1 hash"
    pattern-either:
      - pattern: $C.createHash("sha1", ...)
      - pattern: $C.createHmac("sha1", ...)
    metadata:
      pqc: {slug: sha1-hash, algorithm: SHA-1, function: hash, confidence: medium}

  - id: pqc-js-aes-128-cipher
    languages: [javascript, typescript]
    severity: WARNING
    message: "AES with a 128-bit key [key_size=128]"
    patterns:
      - pattern-either:
          - pattern: $C.createCipheriv("$NAME", ...)
          - pattern: $C.createDecipheriv("$NAME", ...)
      - metavariable-regex: {metavariable: $NAME, regex: "(?i)^aes-?128"}
    metadata:
      pqc: {slug: aes-128-cipher, algorithm: AES, function: symmetric, confidence: high}

  - id: pqc-js-3des-cipher
    languages: [javascript, typescript]
    severity: WARNING
    message: "Triple DES cipher [key_size=168]"
    patterns:
      - pattern-either:
          - pattern: $C.createCipheriv("$NAME", ...)
          - pattern: $C.createDecipheriv("$NAME", ...)
      - metavariable-regex: {metavariable: $NAME, regex: "(?i)^des-ede3|^des3"}
    metadata:
      pqc: {slug: 3des-cipher, algorithm: 3DES, function: symmetric, confidence: high}

  - id: pqc-js-rc4-cipher
    languages: [javascript, typescript]
    severity: WARNING
    message: "RC4 cipher"
    patterns:
      - pattern-either:
          - pattern: $C.createCipheriv("$NAME", ...)
          - pattern: $C.createDecipheriv("$NAME", ...)
      - metavariable-regex: {metavariable: $NAME, regex: "(?i)^rc4"}
    metadata:
      pqc: {slug: rc4-cipher, algorithm: RC4, function: symmetric, confidence: high}
```

Append to `rules/go.yaml`:

```yaml

  - id: pqc-go-md5-hash
    languages: [go]
    severity: WARNING
    message: "MD5 hash"
    pattern-either:
      - pattern: md5.New()
      - pattern: md5.Sum(...)
    metadata:
      pqc: {slug: md5-hash, algorithm: MD5, function: hash, confidence: medium}

  - id: pqc-go-sha1-hash
    languages: [go]
    severity: WARNING
    message: "SHA-1 hash"
    pattern-either:
      - pattern: sha1.New()
      - pattern: sha1.Sum(...)
    metadata:
      pqc: {slug: sha1-hash, algorithm: SHA-1, function: hash, confidence: medium}

  - id: pqc-go-3des-cipher
    languages: [go]
    severity: WARNING
    message: "Triple DES cipher [key_size=168]"
    pattern: des.NewTripleDESCipher(...)
    metadata:
      pqc: {slug: 3des-cipher, algorithm: 3DES, function: symmetric, confidence: high}

  - id: pqc-go-des-cipher
    languages: [go]
    severity: WARNING
    message: "DES cipher [key_size=56]"
    pattern: des.NewCipher(...)
    metadata:
      pqc: {slug: des-cipher, algorithm: DES, function: symmetric, confidence: high}

  - id: pqc-go-rc4-cipher
    languages: [go]
    severity: WARNING
    message: "RC4 cipher"
    pattern: rc4.NewCipher(...)
    metadata:
      pqc: {slug: rc4-cipher, algorithm: RC4, function: symmetric, confidence: high}

  # A curve list without the hybrid group switches off Go's default hybrid
  # key exchange.
  - id: pqc-go-tls-groups-pinned
    languages: [go]
    severity: WARNING
    message: "TLS key exchange groups pinned to classical curves"
    patterns:
      - pattern: "tls.Config{..., CurvePreferences: $CURVES, ...}"
      - pattern-not: "tls.Config{..., CurvePreferences: []tls.CurveID{..., tls.X25519MLKEM768, ...}, ...}"
    metadata:
      pqc: {slug: tls-groups-pinned, algorithm: ECDH, function: key_exchange, confidence: medium}
```

- [ ] **Step 4: Run the test, then the suite**

Run: `uv run pytest tests/test_code_collector.py -q -k weak_hashes`
Expected: PASS.

Run: `uv run pytest -q`
Expected: all pass. `test_real_semgrep_finds_every_seed_and_no_decoy` still passes: the lab repos hold none of these yet (`lab/repos/payments/hashing.py` uses SHA-256).

- [ ] **Step 5: Commit**

```bash
git add rules tests/test_code_collector.py
git commit -m "Code rules: MD5, SHA-1, DES, 3DES, RC4, AES-128 and pinned Go curves"
```

---

### Task 4: Configuration that pins key exchange

**Files:**
- Modify: `pqc/collectors/code.py` (new `scan_config_files`, one more `yield from` in `CodeCollector.collect`)
- Test: `tests/test_code_collector.py`

**Interfaces:**
- Consumes: `_repo_files(repo_root)`, `_relative(repo_root, path)` in `code.py`.
- Produces: `scan_config_files(repo: str) -> list[dict]`; slugs `tls-groups` (nginx `ssl_ecdh_curve`), `ssh-kex` (`KexAlgorithms`), `go-pq-off` (`tlsmlkem=0`); asset type `other`; `crypto.protocol` `TLS` or `SSH`. Task 6 seeds one of each.

How a pinned list becomes one algorithm: if any entry is a hybrid ML-KEM group, the finding names that group (it is inventory and needs no action). Otherwise, if any entry is a draft Kyber group, it names that. Otherwise it names the first entry. SSH names map to the policy's names: `mlkem768x25519…` → `X25519MLKEM768`, `curve25519…` → `X25519`, `ecdh-sha2…` → `ECDH`, `diffie-hellman…` → `DH`; any other SSH name is kept as written and the policy leaves it unclassified.

- [ ] **Step 1: Write the failing tests**

Append to `tests/test_code_collector.py`:

```python
def config_repo(tmp_path, files):
    repo = tmp_path / "ops"
    for name, text in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return str(repo)


def config_found(drafts):
    return {d["asset"]["location"].removeprefix("repo/ops/"): d for d in drafts}


def test_an_nginx_curve_list_without_a_hybrid_group_is_classical(tmp_path):
    repo = config_repo(tmp_path, {"deploy/nginx.conf": (
        "server {\n  listen 443 ssl;\n  ssl_ecdh_curve prime256v1:secp384r1;\n}\n"
        "server {\n  ssl_ecdh_curve X25519MLKEM768:X25519;\n}\n"
        "server {\n  ssl_ecdh_curve X25519Kyber768Draft00:X25519;\n}\n"
        "# ssl_ecdh_curve secp521r1;\n")})
    found = config_found(code.scan_config_files(repo))
    assert {k: v["crypto"]["algorithm"] for k, v in found.items()} == {
        "deploy/nginx.conf#tls-groups-1": "prime256v1",
        "deploy/nginx.conf#tls-groups-2": "X25519MLKEM768",
        "deploy/nginx.conf#tls-groups-3": "X25519Kyber768Draft00",
    }
    first = found["deploy/nginx.conf#tls-groups-1"]
    assert first["asset"] == {"type": "other", "name": "nginx.conf", "environment": "code",
                              "location": "repo/ops/deploy/nginx.conf#tls-groups-1"}
    assert first["crypto"] == {"function": "key_exchange", "algorithm": "prime256v1",
                               "key_size": None, "protocol": "TLS"}
    assert first["evidence"] == ("repo/ops/deploy/nginx.conf:3: ssl_ecdh_curve pins key "
                                 "exchange to prime256v1, secp384r1")
    assert first["confidence"] == "medium"


@pytest.mark.parametrize(
    "line,algorithm",
    [("KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256", "X25519"),
     ("KexAlgorithms ecdh-sha2-nistp384", "ECDH"),
     ("kexalgorithms diffie-hellman-group14-sha256", "DH"),
     ("KexAlgorithms mlkem768x25519-sha256,curve25519-sha256", "X25519MLKEM768"),
     ("KexAlgorithms ^curve25519-sha256", "X25519"),
     ("KexAlgorithms sntrup761x25519-sha512", "sntrup761x25519-sha512")],
)
def test_a_pinned_ssh_key_exchange_list_names_its_algorithm(tmp_path, line, algorithm):
    repo = config_repo(tmp_path, {"sshd_config": f"Port 22\n{line}\n"})
    (draft,) = code.scan_config_files(repo)
    assert draft["asset"]["location"] == "repo/ops/sshd_config#ssh-kex-1"
    assert (draft["crypto"]["algorithm"], draft["crypto"]["protocol"]) == (algorithm, "SSH")
    assert draft["evidence"].startswith("repo/ops/sshd_config:2: KexAlgorithms pins key exchange")


@pytest.mark.parametrize("line", ["KexAlgorithms +diffie-hellman-group1-sha1",
                                  "KexAlgorithms -curve25519-sha256",
                                  "# KexAlgorithms curve25519-sha256"])
def test_an_ssh_line_that_does_not_pin_the_list_is_not_a_finding(tmp_path, line):
    assert code.scan_config_files(config_repo(tmp_path, {"sshd_config": line + "\n"})) == []


def test_switching_off_gos_hybrid_key_exchange_is_a_finding(tmp_path):
    repo = config_repo(tmp_path, {
        "Dockerfile": "FROM scratch\nENV GODEBUG=tlsmlkem=0\n",
        "k8s/deploy.yaml": "env:\n  - name: GODEBUG\n    value: \"http2client=0,tlsmlkem=0\"\n",
        ".env": "GODEBUG=tlsmlkem=0\n",
        "notes.md": "we set tlsmlkem=0 once\n",
    })
    found = config_found(code.scan_config_files(repo))
    assert set(found) == {"Dockerfile#go-pq-off-1", "k8s/deploy.yaml#go-pq-off-1"}
    draft = found["Dockerfile#go-pq-off-1"]
    assert draft["crypto"] == {"function": "key_exchange", "algorithm": "ECDH",
                               "key_size": None, "protocol": "TLS"}
    assert draft["evidence"] == ("repo/ops/Dockerfile:2: Go's hybrid ML-KEM key exchange "
                                 "is switched off (tlsmlkem=0)")


def test_text_from_a_config_file_never_reaches_a_finding(tmp_path):
    hostile = "x25519`<img>\x1b[31m"
    repo = config_repo(tmp_path, {
        "nginx.conf": f"ssl_ecdh_curve {hostile}:[link](http://evil.example);\n",
        "sshd_config": "KexAlgorithms " + "a" * 500 + "\n",
    })
    drafts = code.scan_config_files(repo)
    assert len(drafts) == 2
    for draft in drafts:
        assert draft["crypto"]["algorithm"] == "unknown" and draft["confidence"] == "low"
        assert draft["evidence"].endswith("pins key exchange to a list that could not be read")


def test_config_scan_skips_symlinks_huge_files_and_other_file_types(tmp_path):
    repo = config_repo(tmp_path, {
        "huge.conf": "ssl_ecdh_curve prime256v1;\n" + "#" * (code.MAX_CONFIG_FILE_BYTES + 1),
        "readme.txt": "ssl_ecdh_curve prime256v1;\n",
        ".git/config.conf": "ssl_ecdh_curve prime256v1;\n",
    })
    outside = tmp_path / "outside.conf"
    outside.write_text("ssl_ecdh_curve prime256v1;\n")
    os.symlink(outside, Path(repo) / "link.conf")
    assert code.scan_config_files(repo) == []


def test_the_collector_reports_pinned_configuration(tmp_path, monkeypatch):
    repo = config_repo(tmp_path, {"nginx.conf": "ssl_ecdh_curve prime256v1;\n"})
    monkeypatch.setattr(code, "run_semgrep", lambda target: {"results": [], "paths": {"scanned": []}})
    drafts = list(code.CodeCollector().collect([repo], lab_engagement([repo])))
    assert [d["asset"]["location"] for d in drafts] == ["repo/ops/nginx.conf#tls-groups-1"]
```

- [ ] **Step 2: Run them and see them fail**

Run: `uv run pytest tests/test_code_collector.py -q -k "nginx or ssh or gos_hybrid or config"`
Expected: FAIL with `AttributeError: module 'pqc.collectors.code' has no attribute 'scan_config_files'`.

- [ ] **Step 3: Write the scan**

In `pqc/collectors/code.py`, add after the existing module constants (after `_GO_DIRECTIVE`):

```python
# Configuration that can pin key exchange. Environment files are never read.
CONFIG_SUFFIXES = {".conf", ".cnf", ".yaml", ".yml", ".sh", ".service", ".toml", ".mod", ".go"}
CONFIG_NAMES = {"sshd_config", "ssh_config"}
MAX_CONFIG_FILE_BYTES = 1_000_000
_NAME = re.compile(r"[A-Za-z0-9_.@+-]{1,60}")
_NGINX_GROUPS = re.compile(r"^[ \t]*ssl_ecdh_curve[ \t]+([^;#\n]+);", re.M)
_SSH_KEX = re.compile(r"^[ \t]*KexAlgorithms[ \t=]+([^\s#]+)", re.M | re.I)
_GO_PQ_OFF = re.compile(r"\btlsmlkem=0\b")
_SSH_FAMILY = (("mlkem768x25519", "X25519MLKEM768"), ("curve25519", "X25519"),
               ("ecdh-sha2", "ECDH"), ("diffie-hellman", "DH"))
```

Add after `scan_go_mod`:

```python
def _is_config(path: Path) -> bool:
    return (path.suffix.lower() in CONFIG_SUFFIXES or path.name in CONFIG_NAMES
            or path.name.startswith("Dockerfile"))


def _ssh_algorithm(name: str) -> str:
    lowered = name.lower()
    for marker, algorithm in _SSH_FAMILY:
        if marker in lowered:
            return algorithm
    return name


def _pinned(names: list[str], to_algorithm) -> tuple[str, str, str]:
    """Algorithm, what to say, and confidence for a pinned list of group names.

    A name is used only when it is a plain token, so text from the file cannot
    reach a finding. A hybrid group anywhere in the list decides it; failing
    that a draft Kyber group; failing that the first entry.
    """
    if not names or len(names) > 20 or not all(_NAME.fullmatch(name) for name in names):
        return "unknown", "a list that could not be read", "low"
    algorithms = [to_algorithm(name) for name in names]
    chosen = algorithms[0]
    for marker in ("kyber", "mlkem"):  # mlkem last, so it wins
        chosen = next((a for a in algorithms if marker in a.lower()), chosen)
    return chosen, ", ".join(names), "medium"


def scan_config_files(repo: str) -> list[dict]:
    """Configuration that pins key exchange to classical groups: nginx
    ssl_ecdh_curve, SSH KexAlgorithms, and Go's tlsmlkem=0 switch.

    Evidence never quotes the line; it names the directive and the groups.
    """
    repo_root = Path(repo).resolve()
    drafts = []
    for path in _repo_files(repo_root):
        if not _is_config(path):
            continue
        try:
            if path.stat().st_size > MAX_CONFIG_FILE_BYTES:
                continue
            text = path.read_text(errors="replace")
        except OSError:
            continue
        hits = []  # (slug, offset, algorithm, protocol, what, confidence)
        for match in _NGINX_GROUPS.finditer(text):
            names = [n for n in re.split(r"[:\s]+", match.group(1).strip()) if n]
            algorithm, listed, confidence = _pinned(names, lambda name: name)
            hits.append(("tls-groups", match.start(), algorithm, "TLS",
                         f"ssl_ecdh_curve pins key exchange to {listed}", confidence))
        for match in _SSH_KEX.finditer(text):
            value = match.group(1)
            if value[0] in "+-":
                continue  # adds to or removes from the defaults: not a pinned list
            names = [n for n in value.lstrip("^").split(",") if n]
            algorithm, listed, confidence = _pinned(names, _ssh_algorithm)
            hits.append(("ssh-kex", match.start(), algorithm, "SSH",
                         f"KexAlgorithms pins key exchange to {listed}", confidence))
        for match in _GO_PQ_OFF.finditer(text):
            hits.append(("go-pq-off", match.start(), "ECDH", "TLS",
                         "Go's hybrid ML-KEM key exchange is switched off (tlsmlkem=0)",
                         "medium"))
        where = _relative(repo_root, path)
        counts: dict[str, int] = defaultdict(int)
        for slug, offset, algorithm, protocol, what, confidence in sorted(hits):
            counts[slug] += 1
            line = text.count("\n", 0, offset) + 1
            drafts.append({
                "asset": {"type": "other", "name": path.name, "environment": "code",
                          "location": f"{where}#{slug}-{counts[slug]}"},
                "crypto": {"function": "key_exchange", "algorithm": algorithm,
                           "key_size": None, "protocol": protocol},
                "evidence": f"{where}:{line}: {what}",
                "confidence": confidence,
            })
    return drafts
```

In `CodeCollector.collect`, after `yield from scan_go_mod(str(target))`:

```python
            yield from scan_config_files(str(target))
```

- [ ] **Step 4: Run the tests, then the suite**

Run: `uv run pytest tests/test_code_collector.py -q`
Expected: all pass.

If `test_text_from_a_config_file_never_reaches_a_finding` finds one draft instead of two, the nginx pattern stopped at a character in the hostile text; widen nothing — change the test's hostile text so the directive still ends with `;` on the same line, and keep the assertion that no draft carries it.

Run: `uv run pytest -q`
Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add pqc/collectors/code.py tests/test_code_collector.py
git commit -m "Code collector: nginx, SSH and Go settings that pin key exchange to classical groups"
```

---

### Task 5: Accepted findings, with a reason

**Files:**
- Create: `pqc/accept.py`, `tests/test_accept.py`
- Modify: `pqc/finding.py` (new `Accepted` block, `Finding.accepted`), `schema/finding.schema.json` (regenerated), `pqc/report.py` (`backlog`, summary, new section), `pqc/assess.py` (three new keyword parameters), `pqc/cli.py` (`_cmd_run` loads the file)
- Test: `tests/test_report.py`, `tests/test_assess.py`, `tests/test_cli.py`

**Interfaces:**
- Produces:
  - `pqc.accept.Acceptance` (pydantic): `finding: str`, `reason: str`, `by: str`, `until: Optional[date]`.
  - `pqc.accept.AcceptError(Exception)`.
  - `pqc.accept.load_accepted(path: Path) -> list[Acceptance]` — a missing file gives `[]`.
  - `pqc.accept.apply(findings: list[Finding], acceptances: list[Acceptance], today: date, examined: set[str]) -> tuple[list[Finding], list[str]]`.
  - `Finding.accepted: Optional[Accepted]` where `Accepted` has `reason: str`, `by: str`, `until: Optional[str]`.
  - `assess(findings, engagement, policy, runner=None, top=10, *, accepted=(), today=None, examined=frozenset())`.
  - `report.is_accepted(finding) -> bool`; `backlog()` leaves accepted findings out.
- The file: `accepted.yaml` in the same directory as the engagement file.

```yaml
accepted:
  - finding: code:0123456789ab      # the id from the report
    reason: Names cache entries; it protects nothing.
    by: platform team
    until: 2027-12-31               # optional; after this day it is back in the backlog
```

- [ ] **Step 1: Write the failing tests**

Create `tests/test_accept.py`:

```python
from datetime import date

import pytest

from pqc.accept import AcceptError, Acceptance, apply, load_accepted
from pqc.finding import Finding
from pqc.policy import load_policy
from pqc.scoring import score_findings
from tests.helpers import finding_dict

TODAY = date(2026, 12, 6)


def findings(*records):
    return score_findings([Finding.model_validate(r) for r in records], load_policy("nist"))


def md5():
    return finding_dict(
        collector="code", location="repo/payments/cache.py#md5-hash-1", function="hash",
        algorithm="MD5", key_size=None, quantum_risk="weakened", policy_rule="nist/weak-hash",
        asset_type="source_code", confidence="medium",
    )


def acceptance(record, **over):
    return Acceptance.model_validate(
        {"finding": record["id"], "reason": "Names cache entries; protects nothing.",
         "by": "platform team", **over})


def write(tmp_path, text):
    path = tmp_path / "accepted.yaml"
    path.write_text(text)
    return path


def test_a_missing_file_means_nothing_is_accepted(tmp_path):
    assert load_accepted(tmp_path / "accepted.yaml") == []


def test_the_file_lists_a_finding_a_reason_and_who_accepted_it(tmp_path):
    path = write(tmp_path, (
        "accepted:\n  - finding: code:0123456789ab\n"
        "    reason: Names cache entries; protects nothing.\n"
        "    by: platform team\n    until: 2027-12-31\n"))
    (entry,) = load_accepted(path)
    assert (entry.finding, entry.by, entry.until) == (
        "code:0123456789ab", "platform team", date(2027, 12, 31))


@pytest.mark.parametrize(
    "text",
    ["- finding: code:0123456789ab\n",                                   # not a mapping
     "accepted:\n  - finding: nope\n    reason: long enough reason\n    by: me\n",
     "accepted:\n  - finding: code:0123456789ab\n    reason: short\n    by: me\n",
     "accepted:\n  - finding: code:0123456789ab\n    reason: long enough reason\n",
     "accepted:\n  - finding: code:0123456789ab\n    reason: \"two\\nlines of reason\"\n    by: me\n",
     "accepted:\n  - finding: code:0123456789ab\n    reason: long enough reason\n    by: me\n"
     "    extra: 1\n",
     "accepted:\n"
     "  - {finding: 'code:0123456789ab', reason: long enough reason, by: me}\n"
     "  - {finding: 'code:0123456789ab', reason: another long reason, by: me}\n",
     "accepted: [\n"],
)
def test_a_file_that_is_not_well_formed_is_refused(tmp_path, text):
    with pytest.raises(AcceptError, match="accepted.yaml"):
        load_accepted(write(tmp_path, text))


def test_an_accepted_finding_is_marked_and_everything_else_is_untouched():
    (finding,) = findings(md5())
    out, notes = apply([finding], [acceptance(md5())], TODAY, {"code"})
    assert notes == []
    assert out[0].accepted.reason == "Names cache entries; protects nothing."
    assert out[0].accepted.by == "platform team" and out[0].accepted.until is None
    assert out[0].model_copy(update={"accepted": None}) == finding


def test_an_acceptance_that_has_ended_puts_the_finding_back_with_a_note():
    (finding,) = findings(md5())
    out, notes = apply([finding], [acceptance(md5(), until="2026-12-05")], TODAY, {"code"})
    assert out == [finding]
    assert notes == [f"the acceptance of {finding.id} ended on 2026-12-05; "
                     "it is back in the backlog"]
    still, _ = apply([finding], [acceptance(md5(), until="2026-12-06")], TODAY, {"code"})
    assert still[0].accepted.until == "2026-12-06"


def test_an_acceptance_the_run_did_not_find_is_noted_only_for_collectors_that_ran():
    (finding,) = findings(md5())
    other = Acceptance(finding="tls:0123456789ab", reason="Decommissioned next month.", by="ops")
    _, quiet = apply([finding], [other], TODAY, {"code"})
    _, noted = apply([finding], [other], TODAY, {"code", "tls"})
    assert quiet == []
    assert noted == ["accepted.yaml names tls:0123456789ab, which this run did not find"]


def test_a_finding_triage_renamed_is_accepted_under_its_original_id():
    record = md5()
    renamed = finding_dict(
        collector="code", location="repo/payments/cache.py#md5-hash-1", function="hash",
        algorithm="SHA-1", key_size=None, quantum_risk="weakened", policy_rule="nist/weak-hash",
        asset_type="source_code",
        triage={"verdict": "true_positive", "original_id": record["id"],
                "original_algorithm": "MD5"},
    )
    out, notes = apply(findings(renamed), [acceptance(record)], TODAY, {"code"})
    assert out[0].accepted is not None and notes == []
```

Append to `tests/test_report.py`:

```python
def accepted_md5(reason="Names cache entries; protects nothing."):
    return finding_dict(
        collector="code", location="repo/payments/cache.py#md5-hash-1", function="hash",
        algorithm="MD5", key_size=None, quantum_risk="weakened", policy_rule="nist/weak-hash",
        asset_type="source_code", confidence="medium",
        accepted={"reason": reason, "by": "platform team", "until": "2027-12-31"},
    )


def test_an_accepted_finding_leaves_the_backlog_and_is_listed_with_its_reason():
    findings = scored(accepted_md5(), kex())
    assert [f.asset.location for f in backlog(findings)] == ["tls/a:443/key-exchange"]
    assert len(draft_issues(findings)) == 1
    text = report(findings)
    assert "2 findings from 1 of 2 surfaces. 1 need action" in text
    assert "1 accepted with a recorded reason." in text
    section = text[text.index("## Accepted"):]
    assert "repo/payments/cache.py#md5-hash-1" in section
    assert "Names cache entries; protects nothing. Accepted by platform team, until 2027-12-31." in section
    assert "| Weakened symmetric key or hash | 1 |" in text


def test_a_reason_cannot_add_markup_to_the_report():
    text = report(scored(accepted_md5(reason="see [here](http://evil.example) <b>now</b>")))
    assert "[here](http" not in text and "<b>" not in text


def test_no_accepted_section_when_nothing_is_accepted():
    assert "## Accepted" not in report(scored(kex()))
```

Append to `tests/test_assess.py` (it already defines `engagement(tmp_path)` and imports `assess`, `load_policy`):

```python
def test_accepted_findings_are_marked_before_the_backlog_is_built(tmp_path):
    from datetime import date

    from pqc.accept import Acceptance
    from pqc.report import backlog

    finding = wrapped()
    entry = Acceptance(finding=finding.id, reason="A test double, not shipped.", by="qa")
    result = assess([finding], engagement(tmp_path), load_policy("nist"),
                    accepted=[entry], today=date(2026, 12, 6), examined={"code"})
    assert result.findings[0].accepted.by == "qa"
    assert backlog(result.findings) == []
```

(If `wrapped()` in that file returns a dict rather than a `Finding`, build the `Finding` the way the file's other tests do and take `.id` from it.)

Append to `tests/test_cli.py`:

```python
def test_a_bad_accepted_file_stops_the_run_before_anything_is_contacted(tmp_path, capsys, monkeypatch):
    from pqc import cli

    (tmp_path / "engagement.yaml").write_text(
        "name: acme\ntier: small\npolicy_profile: nist\nmodel_mode: \"off\"\n"
        "scope:\n  tls: [\"localhost:1\"]\ncollectors: [tls]\n")
    (tmp_path / "accepted.yaml").write_text("accepted:\n  - finding: nope\n")
    monkeypatch.setattr(cli, "run", lambda *a, **k: pytest.fail("the run started"))
    assert cli.main(["run", str(tmp_path / "engagement.yaml")]) == 2
    assert "accepted.yaml" in capsys.readouterr().err
```

(`load_policy("nist")` reads `policy/nist.yaml` relative to the repo root, where the tests run. If `tests/test_cli.py` does not import `pytest`, add the import.)

- [ ] **Step 2: Run them and see them fail**

Run: `uv run pytest tests/test_accept.py tests/test_report.py tests/test_assess.py tests/test_cli.py -q`
Expected: collection error for `tests/test_accept.py` (`No module named 'pqc.accept'`); the report tests fail on the unknown `accepted` field; the assess test fails on the unexpected keyword; the CLI test fails because the run starts.

- [ ] **Step 3: Add the finding block**

In `pqc/finding.py`, add after the `Triage` class:

```python
class Accepted(_Strict):
    """Someone accepted this finding, with a reason. It stays in the inventory
    and leaves the backlog."""

    reason: str = Field(min_length=1)
    by: str = Field(min_length=1)
    until: Optional[str] = None
```

and in `Finding`, after the `triage` field:

```python
    accepted: Optional[Accepted] = None
```

Regenerate the schema: `uv run python -m pqc.finding > schema/finding.schema.json`

- [ ] **Step 4: Write `pqc/accept.py`**

```python
"""Accepted findings: a person's decision, with a reason, that a finding needs
no action for now. The file sits beside the engagement file. An accepted
finding stays in every output; it only leaves the backlog."""
from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import Optional

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from pqc.finding import Accepted, Finding


class AcceptError(Exception):
    pass


class Acceptance(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding: str = Field(pattern=r"^[a-z0-9]+:[0-9a-f]{12}$")
    reason: str = Field(min_length=10, max_length=300)
    by: str = Field(min_length=1, max_length=100)
    until: Optional[date] = None

    @field_validator("reason", "by")
    @classmethod
    def _one_printable_line(cls, value: str) -> str:
        if not value.isprintable():
            raise ValueError("must be one line of printable text")
        return value


class _File(BaseModel):
    model_config = ConfigDict(extra="forbid")

    accepted: list[Acceptance] = Field(default_factory=list)


def load_accepted(path: Path) -> list[Acceptance]:
    path = Path(path)
    if not path.is_file():
        return []
    try:
        entries = _File.model_validate(yaml.safe_load(path.read_text())).accepted
    except (yaml.YAMLError, ValidationError, UnicodeDecodeError) as exc:
        raise AcceptError(f"accepted.yaml at {path} is invalid: {exc}") from None
    seen: set[str] = set()
    for entry in entries:
        if entry.finding in seen:
            raise AcceptError(f"accepted.yaml at {path} lists {entry.finding} twice")
        seen.add(entry.finding)
    return entries


def apply(findings: list[Finding], acceptances: list[Acceptance], today: date,
          examined: set[str]) -> tuple[list[Finding], list[str]]:
    """Mark the accepted findings. Returns the findings and notes for the report.

    A finding triage renamed is matched by its original id too. An acceptance
    past its `until` day is not applied. One that matches nothing is noted only
    when its collector ran, so a partial run stays quiet.
    """
    by_id = {entry.finding: entry for entry in acceptances}
    used: set[str] = set()
    notes: list[str] = []
    out: list[Finding] = []
    for finding in findings:
        entry = by_id.get(finding.id)
        if entry is None and finding.triage is not None:
            entry = by_id.get(finding.triage.original_id)
        if entry is None:
            out.append(finding)
            continue
        used.add(entry.finding)
        if entry.until is not None and entry.until < today:
            notes.append(f"the acceptance of {finding.id} ended on {entry.until.isoformat()}; "
                         "it is back in the backlog")
            out.append(finding)
            continue
        out.append(finding.model_copy(update={"accepted": Accepted(
            reason=entry.reason, by=entry.by,
            until=entry.until.isoformat() if entry.until else None)}))
    for entry in acceptances:
        if entry.finding not in used and entry.finding.split(":")[0] in examined:
            notes.append(f"accepted.yaml names {entry.finding}, which this run did not find")
    return out, notes
```

- [ ] **Step 5: Report, assess and CLI**

In `pqc/report.py`, replace `backlog` and add `is_accepted` above it:

```python
def is_accepted(finding: Finding) -> bool:
    return finding.accepted is not None


def backlog(findings: list[Finding]) -> list[Finding]:
    """What needs action, highest priority first."""
    return rank([f for f in findings
                 if f.score and not is_dismissed(f) and not is_accepted(f)])
```

In `build_report`, replace the two summary lines

```python
    summary = f"{len(findings)} findings from {ok} of {len(surfaces)} surfaces. {len(ranked)} need action"
    summary += f"; {len(assumed)} of those are ranked using assumed values." if assumed else "."
```

with

```python
    accepted = [f for f in findings if is_accepted(f)]
    summary = f"{len(findings)} findings from {ok} of {len(surfaces)} surfaces. {len(ranked)} need action"
    summary += f"; {len(assumed)} of those are ranked using assumed values." if assumed else "."
    if accepted:
        summary += f" {len(accepted)} accepted with a recorded reason."
```

and insert before the `if notes:` block:

```python
    if accepted:
        lines += ["", "## Accepted", "",
                  "Someone accepted these with a recorded reason. They stay in the "
                  "inventory and are not in the backlog:", ""]
        for f in accepted:
            until = f", until {_cell(f.accepted.until)}" if f.accepted.until else ""
            lines.append(
                f"- `{_cell(f.asset.location)}` (`{f.id}`): {_cell(f.accepted.reason)} "
                f"Accepted by {_cell(f.accepted.by)}{until}."
            )
```

In `pqc/assess.py`, add imports `from datetime import date` and `from pqc.accept import apply`, change the signature and add the marking step after scoring:

```python
def assess(findings: list[Finding], engagement: Engagement, policy: Policy,
           runner: Optional[Runner] = None, top: int = 10, *,
           accepted=(), today: Optional[date] = None,
           examined=frozenset()) -> Assessment:
```

```python
    scored = sorted(score_findings(findings, policy), key=lambda f: f.id)
    if accepted:
        scored, more = apply(scored, list(accepted), today or date.today(), set(examined))
        notes += more
```

In `pqc/cli.py`, import `from pqc.accept import AcceptError, load_accepted`. In `_cmd_run`, load the file before the run and add `AcceptError` to the `except`:

```python
        for name in engagement.collectors:
            get(name)
        acceptances = load_accepted(Path(args.engagement).parent / "accepted.yaml")
        result = run(engagement, policy, only=args.only)
    except (EngagementError, PolicyError, UnknownCollector, AcceptError) as exc:
```

and pass the same three keyword arguments to both `assess(...)` calls in `_cmd_run`:

```python
    examined = {s.collector for s in result.surfaces if s.status == "ok"}
    marking = {"accepted": acceptances, "examined": examined}
```

```python
        assessment = assess(
            result.findings, engagement, policy, make_runner(engagement, out_dir, args.no_model),
            **marking,
        )
```

```python
        assessment = assess(result.findings, engagement, policy, None, **marking)
```

(`today` is left to default to the current day.)

- [ ] **Step 6: Run the tests, then the suite**

Run: `uv run pytest tests/test_accept.py tests/test_report.py tests/test_assess.py tests/test_cli.py tests/test_finding.py -q`
Expected: all pass.

Run: `uv run pytest -q`
Expected: all pass.

- [ ] **Step 7: Commit**

```bash
git add pqc schema tests
git commit -m "Accepted findings: accepted.yaml records a reason and takes a finding out of the backlog"
```

---

### Task 6: Seed the lab, accept one finding, document

**Files:**
- Create: `lab/repos/payments/cache.py`, `lab/repos/auth/session.js`, `lab/repos/legacy/digest.go`, `lab/repos/legacy/server.go`, `lab/repos/legacy/Dockerfile`, `lab/repos/legacy/deploy/nginx.conf`, `lab/repos/legacy/deploy/sshd_config`, `engagements/lab/accepted.yaml`
- Modify: `evals/ground_truth.yaml` (nine items), `engagements/lab/baseline/cbom.json` (regenerated), `tests/test_code_collector.py` (`test_real_semgrep_finds_every_seed_and_no_decoy`), `tests/test_evaluate.py` (27 → 36), `tests/test_lab_e2e.py`, `README.md`, `blueprint/discovery-guide.md`, `blueprint/adoption-guide.md`, `blueprint/engagement-kit.md`
- Test: `tests/test_lab_e2e.py`, `tests/test_blueprint.py`

**Interfaces:**
- Consumes: everything from Tasks 1–5.

- [ ] **Step 1: Write the seeds**

`lab/repos/payments/cache.py`:

```python
"""Cache keys. MD5 here names entries; it protects nothing."""
import hashlib


def cache_key(name: str) -> str:
    return hashlib.md5(name.encode()).hexdigest()
```

`lab/repos/auth/session.js`:

```javascript
// Session cookies, encrypted with a 128-bit key.
const crypto = require("crypto");

function seal(key, iv, text) {
  const cipher = crypto.createCipheriv("aes-128-cbc", key, iv);
  return Buffer.concat([cipher.update(text, "utf8"), cipher.final()]);
}

module.exports = { seal };
```

`lab/repos/legacy/digest.go`:

```go
package main

import "crypto/sha1"

// fingerprint identifies an upload to the partner API.
func fingerprint(body []byte) []byte {
	h := sha1.New()
	h.Write(body)
	return h.Sum(nil)
}
```

`lab/repos/legacy/server.go`:

```go
package main

import "crypto/tls"

// serverConfig pins the curves the partner's appliance supports.
func serverConfig() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	}
}
```

`lab/repos/legacy/Dockerfile`:

```dockerfile
FROM scratch
# The partner's appliance rejects large key shares.
ENV GODEBUG=tlsmlkem=0
COPY legacy /legacy
ENTRYPOINT ["/legacy"]
```

`lab/repos/legacy/deploy/nginx.conf`:

```nginx
# Partner API: pinned to the curves its appliance supports.
server {
    listen 443 ssl;
    server_name partner.lab;
    ssl_ecdh_curve prime256v1:secp384r1;
}

# Public site: hybrid first.
server {
    listen 443 ssl;
    server_name www.lab;
    ssl_ecdh_curve X25519MLKEM768:X25519;
}

# Pilot from 2023, still offering the draft group.
server {
    listen 443 ssl;
    server_name pilot.lab;
    ssl_ecdh_curve X25519Kyber768Draft00:X25519;
}
```

`lab/repos/legacy/deploy/sshd_config`:

```
Port 22
PermitRootLogin no
KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256
```

- [ ] **Step 2: Extend the seed test and see the lab's nine new findings**

In `tests/test_code_collector.py::test_real_semgrep_finds_every_seed_and_no_decoy`, add to the expected dict:

```python
        "repo/payments/cache.py#md5-hash-1": ("MD5", None, "medium"),
        "repo/auth/session.js#aes-128-cipher-1": ("AES", 128, "high"),
        "repo/legacy/digest.go#sha1-hash-1": ("SHA-1", None, "medium"),
        "repo/legacy/server.go#tls-groups-pinned-1": ("ECDH", None, "medium"),
        "repo/legacy/Dockerfile#go-pq-off-1": ("ECDH", None, "medium"),
        "repo/legacy/deploy/nginx.conf#tls-groups-1": ("prime256v1", None, "medium"),
        "repo/legacy/deploy/nginx.conf#tls-groups-2": ("X25519MLKEM768", None, "medium"),
        "repo/legacy/deploy/nginx.conf#tls-groups-3": ("X25519Kyber768Draft00", None, "medium"),
        "repo/legacy/deploy/sshd_config#ssh-kex-1": ("X25519", None, "medium"),
```

Run: `uv run pytest tests/test_code_collector.py -q -k every_seed`
Expected: PASS. (Had the seeds been written after this edit it would have failed with nine missing keys; if it fails now, the difference names the seed or rule at fault.)

- [ ] **Step 3: Ground truth**

Append to `evals/ground_truth.yaml`:

```yaml

  # Step 7: weak hashes and ciphers, pinned configuration, a draft PQC group.
  - id: gt-code-payments-md5-cache-key
    collector: code
    location: repo/payments/cache.py#md5-hash-1
    algorithm: MD5
    quantum_risk: weakened

  - id: gt-code-auth-aes-128
    collector: code
    location: repo/auth/session.js#aes-128-cipher-1
    algorithm: AES
    key_size: 128
    quantum_risk: weakened

  - id: gt-code-legacy-sha1
    collector: code
    location: repo/legacy/digest.go#sha1-hash-1
    algorithm: SHA-1
    quantum_risk: weakened

  - id: gt-code-legacy-go-curves-pinned
    collector: code
    location: repo/legacy/server.go#tls-groups-pinned-1
    algorithm: ECDH
    quantum_risk: hndl

  - id: gt-code-legacy-go-pq-off
    collector: code
    location: repo/legacy/Dockerfile#go-pq-off-1
    algorithm: ECDH
    quantum_risk: hndl

  - id: gt-code-legacy-nginx-classical
    collector: code
    location: repo/legacy/deploy/nginx.conf#tls-groups-1
    algorithm: prime256v1
    quantum_risk: hndl

  - id: gt-code-legacy-nginx-hybrid
    collector: code
    location: repo/legacy/deploy/nginx.conf#tls-groups-2
    algorithm: X25519MLKEM768
    quantum_risk: hybrid

  - id: gt-code-legacy-nginx-draft
    collector: code
    location: repo/legacy/deploy/nginx.conf#tls-groups-3
    algorithm: X25519Kyber768Draft00
    quantum_risk: pre_standard

  - id: gt-code-legacy-sshd-kex
    collector: code
    location: repo/legacy/deploy/sshd_config#ssh-kex-1
    algorithm: X25519
    quantum_risk: hndl
```

In `tests/test_evaluate.py::test_ground_truth_file_loads_and_is_well_formed`, change the three `27` to `36`.

Run: `uv run pytest tests/test_evaluate.py -q`
Expected: PASS.

- [ ] **Step 4: Accept the cache key in the lab**

Get the id:

```bash
uv run python -c "from pqc.finding import stable_id; print(stable_id('code', 'repo/payments/cache.py#md5-hash-1', 'hash', 'MD5', None))"
```

Write `engagements/lab/accepted.yaml` with the id printed:

```yaml
# Findings a person has accepted, with the reason. They stay in the inventory
# and leave the backlog. See blueprint/engagement-kit.md.
accepted:
  - finding: <the id printed above>
    reason: MD5 names cache entries here; it protects nothing.
    by: lab maintainers
```

- [ ] **Step 5: Lab tests**

The lab must be running (`lab/up.sh`). In `tests/test_lab_e2e.py`:

Replace the top-of-ranking assertions in `test_the_seeded_high_risk_items_rank_at_the_top` (the block from the "Five seeded items tie" comment through the `ranked[5].score < 100.0` line) with:

```python
    # Nine seeded items tie at the top score; the tenth is lower.
    top = {f.asset.location for f in ranked if f.score == 100.0}
    assert top == {
        "tls/localhost:8443/key-exchange",
        "repo/payments/keys.py#rsa-keygen-1",
        "repo/legacy/main.go#rsa-keygen-1",
        "aws/123456789012/us-east-1/elb/shop/listener/443/key-exchange",
        "aws/123456789012/us-east-1/kms/key/bdd640fb-0667-4ad1-9c80-317fa3b1799d",
        "repo/legacy/server.go#tls-groups-pinned-1",
        "repo/legacy/Dockerfile#go-pq-off-1",
        "repo/legacy/deploy/nginx.conf#tls-groups-1",
        "repo/legacy/deploy/sshd_config#ssh-kex-1",
    }
    assert {f.crypto.quantum_risk for f in ranked[:9]} == {"hndl"} and ranked[9].score < 100.0
```

In the same test, the last assertion says no `hybrid`, `pqc` or `pqc_ready` finding is ranked; it still holds (the hybrid nginx block scores zero).

Change the `owners-by-risk` count from `22` to `26`: that query counts `hndl`, `signature` and `no_pqc_support` findings, and this step adds four `hndl` ones. If the number is not 26, find out which finding accounts for the difference before changing the assertion.

Append:

```python
def test_an_accepted_finding_leaves_the_backlog_and_stays_everywhere_else(tmp_path):
    from datetime import date

    from pqc.accept import load_accepted
    from pqc.cbom import build_cbom
    from pqc.evaluate import evaluate, load_ground_truth
    from pqc.report import build_report

    engagement = load_engagement(Path("engagements/lab/engagement.yaml"))
    policy = load_policy(engagement.policy_profile)
    result = run(engagement, policy, only=["code"])
    assert result.ok, result.surfaces
    accepted = load_accepted(Path("engagements/lab/accepted.yaml"))
    assert len(accepted) == 1
    plain = assess(result.findings, engagement, policy).findings
    marked = assess(result.findings, engagement, policy, accepted=accepted,
                    today=date(2026, 12, 6), examined={"code"}).findings

    cache = "repo/payments/cache.py#md5-hash-1"
    assert cache in {f.asset.location for f in backlog(plain)}
    assert cache not in {f.asset.location for f in backlog(marked)}
    assert len(backlog(marked)) == len(backlog(plain)) - 1
    assert build_cbom(marked, result.run_id)["components"] == \
        build_cbom(plain, result.run_id)["components"]
    items = [i for i in load_ground_truth(Path("evals/ground_truth.yaml"))
             if i["collector"] == "code"]
    assert evaluate(marked, items).recall == evaluate(plain, items).recall == 1.0
    text = build_report(engagement, result.run_id, result.surfaces, marked, [])
    assert "## Accepted" in text and "it protects nothing" in text
```

Run: `uv run pytest -m lab -q`
Expected: every lab test except the baseline one passes; `test_the_lab_matches_its_committed_baseline` fails with nine new findings. (If `build_cbom` output differs between `marked` and `plain`, the CBOM is reading the new field: it must not.)

- [ ] **Step 6: Run the lab and accept the new baseline**

```bash
uv run pqc run engagements/lab/engagement.yaml --no-model
uv run pqc eval engagements/lab/engagement.yaml
uv run pqc drift engagements/lab/engagement.yaml
```

Expected: `36 findings`; `code 16 16 100% 16 100%` and `overall recall 100%, precision 100%`; drift lists nine new findings, four of them `hndl` under "new, at quantum risk", and FAILS. The report (`engagements/lab/out/report.md`) has an "Accepted" section with the cache key.

Read the nine lines. If they are exactly the nine seeded locations:

```bash
uv run pqc drift engagements/lab/engagement.yaml --accept
uv run pqc drift engagements/lab/engagement.yaml
uv run pytest -m lab -q
```

Expected: `baseline written … 36 findings`, then `PASS`, then all lab tests pass.

- [ ] **Step 7: Documentation**

`README.md`:
- In the lab table, extend the code rows (or add one) to say: "an MD5 cache key, an AES-128 cookie cipher, a SHA-1 fingerprint, a pinned Go curve list, `tlsmlkem=0` in a Dockerfile, an nginx file with a classical, a hybrid and a draft-Kyber curve list, and an SSH key-exchange list".
- Wherever the lab's totals appear (27 findings, 22 at the previous step), make them 36.
- Add a short section "Accepting a finding" after the drift section:

```markdown
## Accepting a finding

Some findings need no action: an MD5 that names cache entries, a test double.
Record the decision in `accepted.yaml` beside the engagement file:

    accepted:
      - finding: code:0123456789ab
        reason: MD5 names cache entries here; it protects nothing.
        by: platform team
        until: 2027-12-31

The finding stays in the inventory, the CBOM and the drift baseline. It leaves
the ranked backlog and the issue drafts, and the report lists it under
"Accepted" with the reason. After the `until` day it returns to the backlog.
```

- Add under the safety notes: "The code collector reads configuration files for three settings only and never opens environment files."
- Add at the end a "Related work" line: "The weak-cryptography and pinned-configuration checks were prompted by a comparison with the `quantum-safe` agent skill by Alvaro Cintas (MIT). No code or text was taken from it."

`blueprint/discovery-guide.md`:
- Change the `weakened` row to: `| \`weakened\` | A symmetric key shorter than 256 bits, a broken cipher or a weak hash | AES-128; 3DES; RC4; MD5; SHA-1 |`
- In the surface table's code row, add to what is covered: "settings that pin key exchange to classical groups (nginx `ssl_ecdh_curve`, SSH `KexAlgorithms`, Go `CurvePreferences` and `tlsmlkem=0`)"; add to what is not covered: "ECB mode and TLS protocol versions; AES-128 in Python and Go; other servers' configuration formats".

`blueprint/adoption-guide.md`, under "Known limits", add:

```markdown
- **Hash findings need a person.** A pattern cannot tell an MD5 signature from
  an MD5 cache key, so every use is reported at medium confidence. Accept the
  harmless ones with a reason; see the engagement kit.
```

`blueprint/engagement-kit.md`: add a section "Accepted findings" that says who may accept (the asset's owner, with the sponsor's agreement), what a reason must say (what the cryptography protects, and why that is acceptable), that every acceptance should carry an `until` date on a client engagement, and shows the file format above.

Run: `uv run pytest tests/test_blueprint.py -q`
Expected: PASS. That test checks backticked names against what exists; if it rejects a new name, either the name is wrong or it is prose that should not be in backticks.

- [ ] **Step 8: Run everything and commit**

Run: `uv run pytest -q` and `uv run pytest -m lab -q`
Expected: all pass.

```bash
git add lab/repos engagements/lab evals tests README.md blueprint
git commit -m "Seed the lab with weak cryptography and pinned configuration; accept one finding; document"
```

---

## After the last task

- The video's totals (27 findings, 10 surfaces) will be out of date: the lab then holds 36 findings. Tell the user; do not re-render unasked.
- The skills are not changed by this plan. The report skill's background list does not mention `pre_standard` or `weakened`; note that as a follow-up rather than editing a skill without its evals.
- Ask the user before merging or pushing.
