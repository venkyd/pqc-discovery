# Step 6: AWS Collector Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** One read-only AWS collector whose findings (KMS keys, ACM certificates, load balancer TLS policies) appear in the same CBOM, graph, report and drift check as every other collector's, with no downstream change.

**Architecture:** The engagement scope gains one kind, `aws`: an account and region, reached either with a named profile or at a local emulator. The collector checks the caller's account against the engagement before it reads anything, and can only issue calls on a fixed read-only list. In the lab the target is an AWS emulator (moto) in one more container, seeded at startup; unit tests use the same emulator in-process.

**Tech Stack:** As steps 1 to 5, plus `boto3` (runtime) and `moto` (tests and the lab container `motoserver/moto:5.2.6`).

**Spec:** `docs/superpowers/specs/2026-12-05-pqc-discovery-accelerator-design.md` (collector table row "cloud (stretch)", build order step 6: "Sandbox findings appear in the same graph with no downstream change").

## Global Constraints

- All earlier constraints apply: metadata only, scope enforced in code, lab targets only, no Claude attribution in commits, run from the repo root with `export VIRTUAL_ENV=` before `uv`.
- This step never contacts real AWS. Every test and the lab use the emulator. Nothing reads the user's AWS credentials or profiles.
- "No downstream change" means no edit to `pqc/engine.py`, `pqc/cbom.py`, `pqc/graph.py`, `pqc/scoring.py`, `pqc/report.py`, `pqc/drift.py` or `policy/nist.yaml`. The step changes `pqc/engagement.py` (the new scope kind), adds `pqc/collectors/aws.py` and registers it.
- The collector issues only the calls in its read-only list. Seeding the emulator (which needs write calls) lives in `lab/aws/seed.py`, never in `pqc/`.
- Credentials never appear in an engagement file, a finding, a log line or an error message.
- Unit tests never call a network or a model. Lab tests are marked `lab`.
- Pushing is not part of this plan.

### Decisions made with the user

- The lab target is a local emulator, not a real account.
- Step 6 is the AWS collector only. The "Deferred to step 6" list in the blueprint additions stays deferred.

### Refinements to the spec made by this plan

- **What is read.** Customer-managed asymmetric KMS keys, ACM certificates, and HTTPS/TLS listeners of Application and Network Load Balancers. Not read: symmetric and HMAC KMS keys (256-bit, not at risk), AWS-managed keys, Classic Load Balancers, CloudFront, API Gateway, and anything else. The blueprint lists these as gaps.
- **A listener's key exchange is inferred from its security policy name.** AWS documents that policies with `PQ` in the name offer hybrid ML-KEM key exchange and that others are classical. The finding says so in its evidence and has confidence `medium`, because no handshake was observed.
- **A load balancer's scheme sets exposure.** `internet-facing` is `internet`, `internal` is `internal`. This is observed, so the engagement file need not declare it; a declaration is only used where the collector reports none.
- **An emulator endpoint must be loopback.** `endpoint_url` is accepted only for `localhost` or `127.0.0.1`, and the collector then uses fixed dummy credentials. A real account is reached only through a named `profile`.

## Review Focus

1. **Credentials that belong to a different account than the engagement names.** Expected: the collector refuses before reading anything, and says which account it saw. (Task 2)
2. **An `endpoint_url` that is not loopback, or a target with both or neither of `profile` and `endpoint_url`.** Expected: the engagement file is rejected. (Task 1)
3. **Real AWS credentials in the environment while the target is the emulator.** Expected: the emulator is sent the dummy credentials, never the real ones. (Task 2)
4. **An API error on one service (access denied, throttling, unreachable).** Expected: the surface is reported failed with one clear line; findings gathered before it are kept; no traceback. (Task 2)
5. **A key spec or certificate key type the mapping does not know.** Expected: reported and classified `unknown`, not dropped. (Tasks 2, 3)
6. **More results than one page.** Expected: every page is read. (Task 2, by using paginators; exercised with a small page size)

## File Structure

| File | Responsibility |
| --- | --- |
| `pqc/engagement.py` | `AwsTarget`, `Scope.aws` |
| `pqc/collectors/aws.py` | The collector: reader with a read-only list, identity check, KMS, ACM, load balancers |
| `pqc/collectors/__init__.py` | Registers it |
| `tests/test_aws_collector.py`, `tests/test_engagement.py` | Unit tests |
| `lab/docker-compose.yml`, `lab/aws/seed.py`, `lab/up.sh` | The emulator and its seed |
| `engagements/lab/engagement.yaml`, `engagements/lab/baseline/cbom.json`, `evals/ground_truth.yaml` | The lab engagement gains the AWS target |
| `tests/test_lab_e2e.py`, `tests/test_evaluate.py`, `tests/test_engagements.py` | Lab and count tests |
| `README.md`, `blueprint/discovery-guide.md`, `blueprint/adoption-guide.md`, `blueprint/tiers.md`, `skills/skills/pqc-engagement/SKILL.md`, `tests/test_skill_evals.py` | Documentation and the kickoff skill |

---

### Task 1: The `aws` scope kind

**Files:**
- Modify: `pqc/engagement.py`, `pyproject.toml` (dependencies)
- Test: `tests/test_engagement.py`

**Interfaces:**
- Produces: `AwsTarget(account, region, profile=None, endpoint_url=None)`; `Scope.aws: list[AwsTarget]`; `engagement.targets("aws")` returns dicts with all four keys; `engagement.require_in_scope("aws", target_dict)`.

- [ ] **Step 1: Add the dependencies**

In `pyproject.toml`, add `"boto3>=1.40",` to `dependencies` and `"moto[acm,ec2,elbv2,kms,sts]>=5.1",` to the `dev` group. Run `uv lock && uv sync`.
Expected: both resolve; `uv run python -c "import boto3, moto"` prints nothing.

- [ ] **Step 2: Write the failing tests**

Append to `tests/test_engagement.py` (it already has a helper that builds an engagement dict; if its name differs from `base()` below, use the file's own helper and record a ruling):

```python


AWS = {"account": "123456789012", "region": "us-east-1"}


def aws_engagement(**target):
    return Engagement.model_validate({
        "name": "lab", "tier": "small", "policy_profile": "nist", "model_mode": "off",
        "scope": {"aws": [{**AWS, **target}]}, "collectors": ["aws"],
    })


def test_an_aws_target_names_an_account_a_region_and_one_way_in():
    engagement = aws_engagement(profile="readonly")
    assert engagement.targets("aws") == [
        {**AWS, "profile": "readonly", "endpoint_url": None}
    ]
    engagement.require_in_scope("aws", engagement.targets("aws")[0])
    emulator = aws_engagement(endpoint_url="http://127.0.0.1:15000")
    assert emulator.targets("aws")[0]["endpoint_url"] == "http://127.0.0.1:15000"


def test_another_account_or_region_is_out_of_scope():
    engagement = aws_engagement(profile="readonly")
    for other in ({"account": "999999999999"}, {"region": "eu-west-1"}):
        target = {**engagement.targets("aws")[0], **other}
        with pytest.raises(ScopeError):
            engagement.require_in_scope("aws", target)


@pytest.mark.parametrize(
    "target",
    [{},  # neither a profile nor an endpoint
     {"profile": "readonly", "endpoint_url": "http://127.0.0.1:15000"},  # both
     {"endpoint_url": "http://example.com:5000"},  # not loopback
     {"endpoint_url": "https://kms.us-east-1.amazonaws.com"},
     {"endpoint_url": "http://127.0.0.1.example.com:5000"},
     {"endpoint_url": "http://user:pass@127.0.0.1:5000"},
     {"endpoint_url": "ftp://127.0.0.1:5000"},
     {"profile": "readonly", "account": "12345"},
     {"profile": "readonly", "region": "US East"},
     {"profile": "readonly", "secret_access_key": "x"}],
)
def test_an_aws_target_that_is_not_safe_to_use_is_rejected(target):
    with pytest.raises(ValidationError):
        aws_engagement(**target)
```

Make sure the file imports `pytest`, `ValidationError` (from `pydantic`), `Engagement` and `ScopeError`.

- [ ] **Step 3: Run the tests to verify they fail**

Run: `uv run pytest tests/test_engagement.py -q -k aws`
Expected: FAIL. `scope.aws` is an extra field.

- [ ] **Step 4: Implement**

In `pqc/engagement.py`, add `model_validator` to the pydantic import and `from urllib.parse import urlsplit`. Add after `KubernetesTarget`:

```python
class AwsTarget(BaseModel):
    """One AWS account and region. It is reached either with a named profile
    (a real account) or at a loopback endpoint (a local emulator), never both.
    Credentials are never written here."""

    model_config = ConfigDict(extra="forbid")

    account: str = Field(pattern=r"^\d{12}$")
    region: str = Field(pattern=r"^[a-z]{2}(-[a-z]+)+-\d$")
    profile: Optional[str] = Field(default=None, pattern=r"^[A-Za-z0-9_.@-]+$")
    endpoint_url: Optional[str] = None

    @model_validator(mode="after")
    def _one_way_in(self) -> "AwsTarget":
        if (self.profile is None) == (self.endpoint_url is None):
            raise ValueError("an aws target names either a profile or an endpoint_url")
        if self.endpoint_url is not None:
            url = urlsplit(self.endpoint_url)
            try:
                port = url.port
            except ValueError:
                port = None
            loopback = url.hostname in ("localhost", "127.0.0.1")
            plain = not (url.username or url.password or url.query or url.fragment)
            if url.scheme != "http" or not loopback or port is None or not plain \
                    or url.path not in ("", "/"):
                raise ValueError(
                    "endpoint_url is for a local emulator and must be "
                    "http://localhost:PORT or http://127.0.0.1:PORT"
                )
        return self
```

In `Scope`, add `aws: list[AwsTarget] = Field(default_factory=list)` after `ldap`.

- [ ] **Step 5: Run the tests to verify they pass**

Run: `uv run pytest tests/test_engagement.py -q` then `uv run pytest -q`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add pyproject.toml uv.lock pqc/engagement.py tests/test_engagement.py
git commit -m "Add the aws scope kind: an account and region, by profile or local emulator"
```

---

### Task 2: The collector: reader, identity check and KMS keys

**Files:**
- Create: `pqc/collectors/aws.py`, `tests/test_aws_collector.py`
- Modify: `pqc/collectors/__init__.py`

**Interfaces:**
- Consumes: `engagement.targets("aws")` dicts from Task 1; `CollectorError`, `register`.
- Produces: `AwsCollector` (`name = "aws"`, `scope_kind = "aws"`); `Reader(target)` with `.one(service, operation, **kwargs) -> dict`, `.pages(service, operation, key, **kwargs) -> list` and `.calls: list[tuple]`; `READ_ONLY`; `EMULATOR_KEY`; `kms_drafts(reader, prefix)`. Locations start `aws/<account>/<region>/`.

- [ ] **Step 1: Write the failing tests**

`tests/test_aws_collector.py`:

```python
"""The AWS collector against an in-process emulator. No network is used."""
import json

import boto3
import pytest
from moto import mock_aws

from pqc.collectors import aws
from pqc.collectors.base import CollectorError
from pqc.engagement import Engagement, ScopeError

ACCOUNT, REGION = "123456789012", "us-east-1"
ENDPOINT = "http://127.0.0.1:15000"
PREFIX = f"aws/{ACCOUNT}/{REGION}"


def engagement(**target):
    target = {"account": ACCOUNT, "region": REGION, "endpoint_url": ENDPOINT, **target}
    return Engagement.model_validate({
        "name": "lab", "tier": "small", "policy_profile": "nist", "model_mode": "off",
        "scope": {"aws": [target]}, "collectors": ["aws"],
    })


def client(service):
    """A client for seeding the emulator in tests. The collector has its own."""
    return boto3.client(service, region_name=REGION, endpoint_url=ENDPOINT,
                        aws_access_key_id="testing", aws_secret_access_key="testing")


def collect(eng=None):
    eng = eng or engagement()
    return list(aws.AwsCollector().collect(eng.targets("aws"), eng))


@pytest.fixture
def cloud():
    with mock_aws():
        yield


def by_location(drafts):
    return {d["asset"]["location"]: d for d in drafts}


def test_customer_asymmetric_keys_are_reported_with_their_use(cloud):
    kms = client("kms")
    wrap = kms.create_key(KeySpec="RSA_2048", KeyUsage="ENCRYPT_DECRYPT")["KeyMetadata"]["KeyId"]
    sign = kms.create_key(KeySpec="ECC_NIST_P256", KeyUsage="SIGN_VERIFY")["KeyMetadata"]["KeyId"]
    kms.create_alias(AliasName="alias/payments-wrapping", TargetKeyId=wrap)
    drafts = by_location(collect())
    assert set(drafts) == {f"{PREFIX}/kms/key/{wrap}", f"{PREFIX}/kms/key/{sign}"}
    wrapping = drafts[f"{PREFIX}/kms/key/{wrap}"]
    assert wrapping["crypto"] == {"function": "encryption", "algorithm": "RSA",
                                  "key_size": 2048, "protocol": None}
    assert wrapping["asset"] == {"type": "key", "name": "alias/payments-wrapping",
                                 "environment": "aws", "location": f"{PREFIX}/kms/key/{wrap}"}
    assert wrapping["confidence"] == "high" and "RSA_2048" in wrapping["evidence"]
    signing = drafts[f"{PREFIX}/kms/key/{sign}"]
    assert signing["crypto"]["function"] == "signature"
    assert (signing["crypto"]["algorithm"], signing["crypto"]["key_size"]) == ("ECDSA", 256)
    assert signing["asset"]["name"] == sign


def test_keys_that_are_not_at_risk_or_not_the_customers_are_left_out(cloud):
    kms = client("kms")
    kms.create_key(KeySpec="SYMMETRIC_DEFAULT", KeyUsage="ENCRYPT_DECRYPT")
    kms.create_key(KeySpec="HMAC_256", KeyUsage="GENERATE_VERIFY_MAC")
    doomed = kms.create_key(KeySpec="RSA_2048", KeyUsage="SIGN_VERIFY")["KeyMetadata"]["KeyId"]
    kms.schedule_key_deletion(KeyId=doomed, PendingWindowInDays=7)
    assert collect() == []


@pytest.mark.parametrize(
    "metadata,expected",
    [({"KeySpec": "RSA_4096", "KeyUsage": "SIGN_VERIFY"}, ("signature", "RSA", 4096, "high")),
     ({"KeySpec": "ECC_NIST_P384", "KeyUsage": "KEY_AGREEMENT"}, ("key_exchange", "ECDH", 384, "high")),
     ({"KeySpec": "ML_DSA_65", "KeyUsage": "SIGN_VERIFY"}, ("signature", "ML-DSA-65", None, "high")),
     ({"KeySpec": "SM2", "KeyUsage": "SIGN_VERIFY"}, ("signature", "SM2", None, "low")),
     ({"KeySpec": "FUTURE_1", "KeyUsage": "NEW_USE"}, ("unknown", "FUTURE_1", None, "low"))],
)
def test_key_specs_map_to_an_algorithm_and_unknown_ones_are_kept(metadata, expected):
    crypto, confidence = aws.kms_crypto(metadata)
    assert (crypto["function"], crypto["algorithm"], crypto["key_size"], confidence) == expected


def test_credentials_for_another_account_are_refused_before_anything_is_read(cloud):
    client("kms").create_key(KeySpec="RSA_2048", KeyUsage="ENCRYPT_DECRYPT")
    eng = engagement(account="999999999999")
    calls = []
    original = aws.Reader.__init__

    def recording(self, target):
        original(self, target)
        self.calls = calls

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(aws.Reader, "__init__", recording)
        with pytest.raises(CollectorError) as error:
            collect(eng)
    assert "123456789012" in str(error.value) and "999999999999" in str(error.value)
    assert calls == [("sts", "get_caller_identity")]


def test_a_target_outside_the_engagement_is_refused_before_a_session_exists(cloud, monkeypatch):
    monkeypatch.setattr(aws, "Reader", lambda target: pytest.fail("a session was created"))
    eng = engagement()
    other = {**eng.targets("aws")[0], "region": "eu-west-1"}
    with pytest.raises(ScopeError):
        list(aws.AwsCollector().collect([other], eng))


def test_only_read_only_operations_can_be_issued(cloud):
    reader = aws.Reader(engagement().targets("aws")[0])
    for service, operation in (("kms", "create_key"), ("kms", "decrypt"),
                               ("kms", "get_public_key"), ("acm", "export_certificate"),
                               ("acm", "get_certificate"), ("s3", "list_buckets")):
        with pytest.raises(CollectorError, match="not a read-only call"):
            reader.one(service, operation)
    assert reader.calls == []
    assert all(op.startswith(("list_", "describe_", "get_caller_identity"))
               for _, op in aws.READ_ONLY)


def test_the_emulator_never_receives_real_credentials(cloud, monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAREALREALREALREAL")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "real-secret")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "real-token")
    monkeypatch.setenv("AWS_PROFILE", "production")
    reader = aws.Reader(engagement().targets("aws")[0])
    credentials = reader.session.get_credentials()
    assert (credentials.access_key, credentials.secret_key, credentials.token) == (
        aws.EMULATOR_KEY, aws.EMULATOR_KEY, None)


def test_a_real_account_is_reached_only_through_its_named_profile(monkeypatch):
    seen = {}

    class Session:
        def __init__(self, **kwargs):
            seen.update(kwargs)

    monkeypatch.setattr(aws.boto3, "Session", Session)
    aws.Reader({"account": ACCOUNT, "region": REGION, "profile": "readonly",
                "endpoint_url": None})
    assert seen == {"profile_name": "readonly", "region_name": REGION}


def test_an_api_failure_fails_the_surface_with_one_line(cloud, monkeypatch):
    from botocore.exceptions import ClientError

    def denied(self, service, operation, key, **kwargs):
        raise aws._failure(service, operation, ClientError(
            {"Error": {"Code": "AccessDeniedException", "Message": "no\nforged line"}}, "ListKeys"))

    monkeypatch.setattr(aws.Reader, "pages", denied)
    with pytest.raises(CollectorError) as error:
        collect()
    message = str(error.value)
    assert "kms list_keys" in message and "AccessDeniedException" in message
    assert "\n" not in message


def test_a_missing_profile_is_a_collector_error(monkeypatch, tmp_path):
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "none"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "none"))
    eng = Engagement.model_validate({
        "name": "lab", "tier": "small", "policy_profile": "nist", "model_mode": "off",
        "scope": {"aws": [{"account": ACCOUNT, "region": REGION, "profile": "absent"}]},
        "collectors": ["aws"]})
    with pytest.raises(CollectorError, match="profile"):
        collect(eng)


def test_every_page_is_read(cloud, monkeypatch):
    kms = client("kms")
    made = {kms.create_key(KeySpec="ECC_NIST_P256", KeyUsage="SIGN_VERIFY")["KeyMetadata"]["KeyId"]
            for _ in range(5)}
    monkeypatch.setattr(aws, "PAGE_SIZE", 2)
    found = {d["asset"]["location"].rsplit("/", 1)[-1] for d in collect()}
    assert found == made


def test_no_draft_carries_key_material_or_credentials(cloud):
    kms = client("kms")
    key = kms.create_key(KeySpec="RSA_2048", KeyUsage="ENCRYPT_DECRYPT")["KeyMetadata"]["KeyId"]
    public = kms.get_public_key(KeyId=key)["PublicKey"]
    text = json.dumps(collect())
    import base64

    assert base64.b64encode(public).decode()[:40] not in text
    assert aws.EMULATOR_KEY not in text and "BEGIN" not in text


def test_the_collector_is_registered():
    import pqc.collectors  # noqa: F401
    from pqc.collectors.base import get

    assert get("aws").scope_kind == "aws"
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `uv run pytest tests/test_aws_collector.py -q`
Expected: FAIL with `ImportError: cannot import name 'aws'`.

- [ ] **Step 3: Implement**

`pqc/collectors/aws.py`:

```python
"""AWS collector: a read-only inventory of the cryptography one account and
region hold in KMS, ACM and load balancer listeners.

It reads metadata only. Before it reads anything it checks that the
credentials belong to the account the engagement names. It can issue only the
calls in READ_ONLY: none of them returns key material or changes anything.
"""
from __future__ import annotations

from typing import Iterable, Optional

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from pqc.collectors.base import CollectorError, register
from pqc.engagement import Engagement

# Every call this collector may issue. Anything else is refused in code.
READ_ONLY = frozenset({
    ("sts", "get_caller_identity"),
    ("kms", "list_keys"), ("kms", "describe_key"), ("kms", "list_aliases"),
    ("acm", "list_certificates"), ("acm", "describe_certificate"),
    ("elbv2", "describe_load_balancers"), ("elbv2", "describe_listeners"),
})
# A local emulator is sent these, never the caller's real credentials.
EMULATOR_KEY = "testing"
PAGE_SIZE = 100
_CONFIG = Config(connect_timeout=5, read_timeout=20, retries={"max_attempts": 2})


def _line(value: object) -> str:
    return "".join(ch if ch.isprintable() else "?" for ch in str(value))[:300]


def _failure(service: str, operation: str, exc: Exception) -> CollectorError:
    if isinstance(exc, ClientError):
        detail = exc.response.get("Error", {}).get("Code", "error")
    else:
        detail = type(exc).__name__
    return CollectorError(f"{service} {operation} failed: {_line(detail)}")


class Reader:
    """Issues read-only calls for one target and records each one."""

    def __init__(self, target: dict):
        self.calls: list[tuple[str, str]] = []
        self.endpoint = target["endpoint_url"]
        try:
            if self.endpoint:
                self.session = boto3.Session(
                    region_name=target["region"], aws_access_key_id=EMULATOR_KEY,
                    aws_secret_access_key=EMULATOR_KEY,
                )
            else:
                self.session = boto3.Session(
                    profile_name=target["profile"], region_name=target["region"]
                )
        except BotoCoreError as exc:
            raise CollectorError(
                f"profile {_line(target['profile'])!r} could not be used: {type(exc).__name__}"
            ) from None
        self._clients: dict = {}

    def _client(self, service: str, operation: str):
        if (service, operation) not in READ_ONLY:
            raise CollectorError(f"{service} {operation} is not a read-only call")
        if service not in self._clients:
            self._clients[service] = self.session.client(
                service, endpoint_url=self.endpoint, config=_CONFIG
            )
        self.calls.append((service, operation))
        return self._clients[service]

    def one(self, service: str, operation: str, **kwargs) -> dict:
        client = self._client(service, operation)
        try:
            return getattr(client, operation)(**kwargs)
        except (BotoCoreError, ClientError) as exc:
            raise _failure(service, operation, exc) from None

    def pages(self, service: str, operation: str, key: str, **kwargs) -> list:
        client = self._client(service, operation)
        try:
            paginator = client.get_paginator(operation)
            pages = paginator.paginate(PaginationConfig={"PageSize": PAGE_SIZE}, **kwargs)
            return [item for page in pages for item in page.get(key, [])]
        except (BotoCoreError, ClientError) as exc:
            raise _failure(service, operation, exc) from None


_RSA = {"RSA_2048": 2048, "RSA_3072": 3072, "RSA_4096": 4096}
_ECC = {"ECC_NIST_P256": 256, "ECC_NIST_P384": 384, "ECC_NIST_P521": 521,
        "ECC_SECG_P256K1": 256}
_ML_DSA = {"ML_DSA_44": "ML-DSA-44", "ML_DSA_65": "ML-DSA-65", "ML_DSA_87": "ML-DSA-87"}
_USAGE = {"ENCRYPT_DECRYPT": "encryption", "SIGN_VERIFY": "signature",
          "KEY_AGREEMENT": "key_exchange"}


def kms_crypto(metadata: dict) -> tuple[dict, str]:
    """The crypto block for a key and how sure it is. A spec this does not
    know is kept under its own name, for the policy to leave unclassified."""
    spec = str(metadata.get("KeySpec", "unknown"))
    function = _USAGE.get(metadata.get("KeyUsage"), "unknown")
    confidence = "high" if function != "unknown" else "low"
    if spec in _RSA:
        algorithm, size = "RSA", _RSA[spec]
    elif spec in _ECC:
        algorithm, size = ("ECDH" if function == "key_exchange" else "ECDSA"), _ECC[spec]
    elif spec in _ML_DSA:
        algorithm, size = _ML_DSA[spec], None
    else:
        algorithm, size, confidence = spec, None, "low"
    return {"function": function, "algorithm": algorithm, "key_size": size,
            "protocol": None}, confidence


def kms_drafts(reader: Reader, prefix: str) -> Iterable[dict]:
    aliases: dict[str, str] = {}
    for alias in reader.pages("kms", "list_aliases", "Aliases"):
        if alias.get("TargetKeyId"):
            aliases.setdefault(alias["TargetKeyId"], alias["AliasName"])
    for entry in reader.pages("kms", "list_keys", "Keys"):
        key_id = entry["KeyId"]
        metadata = reader.one("kms", "describe_key", KeyId=key_id)["KeyMetadata"]
        spec = str(metadata.get("KeySpec", ""))
        if metadata.get("KeyManager") != "CUSTOMER":
            continue  # AWS-managed: not the customer's to change
        if metadata.get("KeyState") in ("PendingDeletion", "PendingReplicaDeletion"):
            continue
        if spec == "SYMMETRIC_DEFAULT" or spec.startswith("HMAC_"):
            continue  # 256-bit symmetric and HMAC keys are not at quantum risk
        crypto, confidence = kms_crypto(metadata)
        yield {
            "asset": {"type": "key", "name": aliases.get(key_id, key_id),
                      "environment": "aws", "location": f"{prefix}/kms/key/{key_id}"},
            "crypto": crypto,
            "evidence": (f"KMS key {key_id}: KeySpec {spec}, KeyUsage "
                         f"{metadata.get('KeyUsage')}, state {metadata.get('KeyState')}"),
            "confidence": confidence,
        }


class AwsCollector:
    name = "aws"
    scope_kind = "aws"

    def collect(self, targets: list, engagement: Engagement) -> Iterable[dict]:
        for target in targets:
            engagement.require_in_scope("aws", target)
        for target in targets:
            reader = Reader(target)
            seen = reader.one("sts", "get_caller_identity").get("Account")
            if seen != target["account"]:
                raise CollectorError(
                    f"the credentials are for account {_line(seen)}, but the engagement "
                    f"names {target['account']}; nothing was read"
                )
            prefix = f"aws/{target['account']}/{target['region']}"
            yield from kms_drafts(reader, prefix)


register(AwsCollector())
```

In `pqc/collectors/__init__.py`, add `aws` to the import list (keep the existing `# noqa` comment).

- [ ] **Step 4: Run the tests to verify they pass**

Run: `uv run pytest tests/test_aws_collector.py -q`
Expected: PASS.

If the in-process emulator does not intercept a client created with `endpoint_url` (the test fails with a connection error to `127.0.0.1:15000`), start moto's threaded server in the `cloud` fixture on that port instead (`from moto.server import ThreadedMotoServer`), and record a ruling. If moto rejects `KeySpec="HMAC_256"`, drop that line of the test and record a ruling.

Run: `uv run pytest -q`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add pqc/collectors/aws.py pqc/collectors/__init__.py tests/test_aws_collector.py
git commit -m "Add the AWS collector: account check, read-only calls, KMS keys"
```

---

### Task 3: ACM certificates and load balancer listeners

**Files:**
- Modify: `pqc/collectors/aws.py`
- Test: `tests/test_aws_collector.py`

**Interfaces:**
- Consumes: `Reader`, the `aws/<account>/<region>` prefix.
- Produces: `acm_drafts(reader, prefix)`, `elb_drafts(reader, prefix)`; locations `…/acm/certificate/<id>` and `…/elb/<name>/listener/<port>/key-exchange`; a listener draft has `relations` of type `uses` to each of its certificates and `enrichment.exposure`.

- [ ] **Step 1: Write the failing tests**

Append to `tests/test_aws_collector.py`:

```python


def self_signed(common_name="shop.lab", curve=False):
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.x509.oid import NameOID

    key = (ec.generate_private_key(ec.SECP256R1()) if curve
           else rsa.generate_private_key(public_exponent=65537, key_size=2048))
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    start = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(7)
            .not_valid_before(start).not_valid_after(start + datetime.timedelta(days=3650))
            .sign(key, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM)
    private = key.private_bytes(serialization.Encoding.PEM,
                                serialization.PrivateFormat.TraditionalOpenSSL,
                                serialization.NoEncryption())
    return pem, private


def import_certificate(**kwargs):
    pem, private = self_signed(**kwargs)
    arn = client("acm").import_certificate(Certificate=pem, PrivateKey=private)["CertificateArn"]
    return arn, pem, private


def load_balancer(name="shop", scheme="internet-facing"):
    ec2 = client("ec2")
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    subnets = [ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.0.{n}.0/24",
                                 AvailabilityZone=f"{REGION}{zone}")["Subnet"]["SubnetId"]
               for n, zone in enumerate("ab")]
    elb = client("elbv2")
    arn = elb.create_load_balancer(Name=name, Subnets=subnets, Scheme=scheme,
                                   Type="application")["LoadBalancers"][0]["LoadBalancerArn"]
    group = elb.create_target_group(Name=f"{name}-tg", Protocol="HTTP", Port=80,
                                    VpcId=vpc)["TargetGroups"][0]["TargetGroupArn"]
    return arn, group


def listener(balancer, group, port, policy=None, certificate=None, protocol="HTTPS"):
    kwargs = {"LoadBalancerArn": balancer, "Protocol": protocol, "Port": port,
              "DefaultActions": [{"Type": "forward", "TargetGroupArn": group}]}
    if policy:
        kwargs.update(SslPolicy=policy, Certificates=[{"CertificateArn": certificate}])
    client("elbv2").create_listener(**kwargs)


def test_a_certificate_is_reported_with_its_key_type_and_dates(cloud):
    arn, pem, private = import_certificate()
    ident = arn.rsplit("/", 1)[-1]
    (draft,) = collect()
    assert draft["asset"] == {"type": "tls_certificate", "name": "shop.lab",
                              "environment": "aws",
                              "location": f"{PREFIX}/acm/certificate/{ident}"}
    assert draft["crypto"] == {"function": "signature", "algorithm": "RSA",
                               "key_size": 2048, "protocol": None}
    assert draft["certificate"]["not_before"] == "2026-01-01"
    assert draft["certificate"]["not_after"] == "2035-12-30"
    assert "shop.lab" in draft["certificate"]["subject"]
    assert draft["confidence"] == "high"
    text = json.dumps(draft)
    assert "BEGIN" not in text and pem.decode().splitlines()[1] not in text
    assert private.decode().splitlines()[1] not in text


def test_an_elliptic_curve_certificate_is_read_too(cloud):
    import_certificate(curve=True)
    (draft,) = collect()
    assert (draft["crypto"]["algorithm"], draft["crypto"]["key_size"]) == ("ECDSA", 256)


@pytest.mark.parametrize(
    "key_algorithm,expected",
    [("RSA_2048", ("RSA", 2048, "high")), ("RSA-4096", ("RSA", 4096, "high")),
     ("EC_prime256v1", ("ECDSA", 256, "high")), ("EC-secp384r1", ("ECDSA", 384, "high")),
     ("EC_secp521r1", ("ECDSA", 521, "high")), ("ML_DSA_65", ("ML_DSA_65", None, "low")),
     (None, ("unknown", None, "low"))],
)
def test_certificate_key_types_map_and_unknown_ones_are_kept(key_algorithm, expected):
    assert aws.certificate_key(key_algorithm) == expected


def test_listeners_report_key_exchange_from_their_security_policy(cloud):
    arn, _, _ = import_certificate()
    ident = arn.rsplit("/", 1)[-1]
    balancer, group = load_balancer()
    listener(balancer, group, 443, "ELBSecurityPolicy-2016-08", arn)
    listener(balancer, group, 8443, "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09", arn)
    listener(balancer, group, 80, protocol="HTTP")
    drafts = by_location(collect())
    classical = drafts[f"{PREFIX}/elb/shop/listener/443/key-exchange"]
    hybrid = drafts[f"{PREFIX}/elb/shop/listener/8443/key-exchange"]
    assert f"{PREFIX}/elb/shop/listener/80/key-exchange" not in drafts
    assert classical["crypto"] == {"function": "key_exchange", "algorithm": "ECDH",
                                   "key_size": None, "protocol": "TLS"}
    assert hybrid["crypto"]["algorithm"] == "X25519MLKEM768"
    for draft, policy in ((classical, "ELBSecurityPolicy-2016-08"),
                          (hybrid, "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09")):
        assert draft["asset"]["type"] == "tls_endpoint"
        assert policy in draft["evidence"] and draft["confidence"] == "medium"
        assert draft["enrichment"] == {"exposure": "internet",
                                       "sources": ["exposure: load balancer scheme"]}
        assert draft["relations"] == [
            {"type": "uses", "target": f"{PREFIX}/acm/certificate/{ident}"}]


def test_an_internal_load_balancer_is_internal(cloud):
    arn, _, _ = import_certificate()
    balancer, group = load_balancer(name="back", scheme="internal")
    listener(balancer, group, 443, "ELBSecurityPolicy-2016-08", arn)
    drafts = by_location(collect())
    draft = drafts[f"{PREFIX}/elb/back/listener/443/key-exchange"]
    assert draft["enrichment"]["exposure"] == "internal"


def test_the_engine_classifies_and_ranks_aws_findings_with_no_other_change(cloud):
    from pqc.engine import run
    from pqc.policy import load_policy
    from pqc.scoring import rank, score_findings

    kms = client("kms")
    kms.create_key(KeySpec="RSA_2048", KeyUsage="ENCRYPT_DECRYPT")
    arn, _, _ = import_certificate()
    balancer, group = load_balancer()
    listener(balancer, group, 443, "ELBSecurityPolicy-2016-08", arn)
    listener(balancer, group, 8443, "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09", arn)
    policy = load_policy("nist")
    result = run(engagement(), policy)
    assert result.ok, result.surfaces
    by_risk = sorted(f.crypto.quantum_risk for f in result.findings)
    assert by_risk == ["hndl", "hndl", "hybrid", "signature"]
    top = rank(score_findings(result.findings, policy))[0]
    assert top.asset.location.endswith("/elb/shop/listener/443/key-exchange")
    assert top.score == 100.0 and "exposure" not in top.score_detail.assumed
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `uv run pytest tests/test_aws_collector.py -q`
Expected: the new tests FAIL (`collect()` returns no certificate or listener; `aws.certificate_key` does not exist).

- [ ] **Step 3: Implement**

In `pqc/collectors/aws.py`, add after `kms_drafts`:

```python
# Without this filter the API lists only RSA 1024 and 2048 certificates.
_ACM_KEY_TYPES = ["RSA_1024", "RSA_2048", "RSA_3072", "RSA_4096",
                  "EC_prime256v1", "EC_secp384r1", "EC_secp521r1"]
_CURVES = {"prime256v1": 256, "secp384r1": 384, "secp521r1": 521}


def certificate_key(key_algorithm: Optional[str]) -> tuple[str, Optional[int], str]:
    """Algorithm, key size and confidence for ACM's KeyAlgorithm, which the API
    spells with an underscore or a hyphen."""
    if not key_algorithm:
        return "unknown", None, "low"
    family, _, detail = str(key_algorithm).replace("-", "_").partition("_")
    if family == "RSA" and detail.isdigit():
        return "RSA", int(detail), "high"
    if family == "EC" and detail in _CURVES:
        return "ECDSA", _CURVES[detail], "high"
    return str(key_algorithm), None, "low"


def _day(value: object) -> str:
    return value.date().isoformat() if hasattr(value, "date") else str(value)[:10]


def _certificate_location(prefix: str, arn: str) -> str:
    return f"{prefix}/acm/certificate/{arn.rsplit('/', 1)[-1]}"


def acm_drafts(reader: Reader, prefix: str) -> Iterable[dict]:
    summaries = reader.pages("acm", "list_certificates", "CertificateSummaryList",
                             Includes={"keyTypes": _ACM_KEY_TYPES})
    for summary in summaries:
        arn = summary["CertificateArn"]
        detail = reader.one("acm", "describe_certificate", CertificateArn=arn)["Certificate"]
        if not detail.get("NotAfter"):
            continue  # requested but never issued: there is no certificate yet
        algorithm, size, confidence = certificate_key(detail.get("KeyAlgorithm"))
        not_after = _day(detail["NotAfter"])
        yield {
            "asset": {"type": "tls_certificate",
                      "name": str(detail.get("DomainName") or arn.rsplit("/", 1)[-1]),
                      "environment": "aws", "location": _certificate_location(prefix, arn)},
            "crypto": {"function": "signature", "algorithm": algorithm, "key_size": size,
                       "protocol": None},
            "certificate": {
                "not_before": _day(detail.get("NotBefore") or ""),
                "not_after": not_after,
                "issuer": str(detail.get("Issuer") or "unknown"),
                "subject": str(detail.get("Subject") or "unknown"),
            },
            "evidence": (f"ACM certificate for {detail.get('DomainName')}: KeyAlgorithm "
                         f"{detail.get('KeyAlgorithm')}, not_after {not_after}"),
            "confidence": confidence,
        }


def elb_drafts(reader: Reader, prefix: str) -> Iterable[dict]:
    for balancer in reader.pages("elbv2", "describe_load_balancers", "LoadBalancers"):
        name = balancer["LoadBalancerName"]
        exposure = "internet" if balancer.get("Scheme") == "internet-facing" else "internal"
        listeners = reader.pages("elbv2", "describe_listeners", "Listeners",
                                 LoadBalancerArn=balancer["LoadBalancerArn"])
        for item in listeners:
            if item.get("Protocol") not in ("HTTPS", "TLS"):
                continue
            policy = str(item.get("SslPolicy") or "unknown")
            # AWS: policies with PQ in the name offer hybrid ML-KEM key
            # exchange alongside classical; the others are classical only.
            hybrid = "-PQ-" in policy
            draft = {
                "asset": {"type": "tls_endpoint", "name": f"{name}:{item['Port']}",
                          "environment": "aws",
                          "location": f"{prefix}/elb/{name}/listener/{item['Port']}/key-exchange"},
                "crypto": {"function": "key_exchange",
                           "algorithm": "X25519MLKEM768" if hybrid else "ECDH",
                           "key_size": None, "protocol": "TLS"},
                "evidence": (
                    f"listener {item['Port']} of load balancer {name} uses security policy "
                    f"{policy}, which " + ("offers hybrid ML-KEM key exchange"
                                           if hybrid else "offers classical key exchange only")
                    + "; inferred from the policy, no handshake observed"),
                "confidence": "medium",
                "enrichment": {"exposure": exposure,
                               "sources": ["exposure: load balancer scheme"]},
            }
            certificates = [c["CertificateArn"] for c in item.get("Certificates", [])
                            if ":acm:" in c.get("CertificateArn", "")]
            if certificates:
                draft["relations"] = [
                    {"type": "uses", "target": _certificate_location(prefix, arn)}
                    for arn in certificates]
            yield draft
```

In `AwsCollector.collect`, after `yield from kms_drafts(reader, prefix)` add:

```python
            yield from acm_drafts(reader, prefix)
            yield from elb_drafts(reader, prefix)
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `uv run pytest tests/test_aws_collector.py -q` then `uv run pytest -q`
Expected: PASS.

If the engine rejects a draft's partial `enrichment` (the surface reports dropped records), give the block every field the model requires and record a ruling. If the expected `not_after` differs by a day from `2035-12-30`, compute it in the test from the certificate and record a ruling.

Confirm nothing downstream changed:

Run: `git diff --stat master -- pqc/engine.py pqc/cbom.py pqc/graph.py pqc/scoring.py pqc/report.py pqc/drift.py policy/ | tail -1`
Expected: no output.

- [ ] **Step 5: Commit**

```bash
git add pqc/collectors/aws.py tests/test_aws_collector.py
git commit -m "AWS collector: ACM certificates and load balancer listener policies"
```

---

### Task 4: The emulator in the lab

**Files:**
- Create: `lab/aws/seed.py`
- Modify: `lab/docker-compose.yml`, `lab/up.sh`, `engagements/lab/engagement.yaml`, `engagements/lab/baseline/cbom.json`, `evals/ground_truth.yaml`, `tests/test_lab_e2e.py`, `tests/test_evaluate.py`, `tests/test_engagements.py`

**Interfaces:**
- Consumes: the collector from Tasks 2 and 3.
- Produces: an emulator at `http://127.0.0.1:15000` with a fixed seed, so ids are the same at every start; five ground-truth items for collector `aws`.

This task needs the lab running.

- [ ] **Step 1: Add the container**

In `lab/docker-compose.yml`, add before the `k3s` service's comment:

```yaml
  # AWS emulator (moto). It holds no real resources and needs no credentials.
  aws:
    image: motoserver/moto:5.2.6
    ports:
      - "127.0.0.1:15000:5000"
    healthcheck:
      test: ["CMD", "python", "-c", "import urllib.request; urllib.request.urlopen('http://localhost:5000/moto-api/')"]
      interval: 2s
      timeout: 5s
      retries: 15
```

- [ ] **Step 2: Write the seed script**

`lab/aws/seed.py`:

```python
"""Seeds the lab's AWS emulator. It only ever talks to the loopback emulator:
this is the one place that creates resources, and it is not part of the tool.

The emulator is reset and given a fixed random seed first, so every resource
id is the same at each start and the drift baseline stays valid.
"""
import datetime
import urllib.request

import boto3
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

ENDPOINT = "http://127.0.0.1:15000"
REGION = "us-east-1"


def post(path: str) -> None:
    urllib.request.urlopen(urllib.request.Request(ENDPOINT + path, method="POST")).read()


def client(service: str):
    return boto3.client(service, region_name=REGION, endpoint_url=ENDPOINT,
                        aws_access_key_id="testing", aws_secret_access_key="testing")


def certificate() -> tuple[bytes, bytes]:
    """A self-signed RSA certificate. The key exists only in memory: the import
    call requires it, and it is never written to disk."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "shop.aws.lab")])
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(start).not_valid_after(start + datetime.timedelta(days=3650))
            .sign(key, hashes.SHA256()))
    return (cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM,
                              serialization.PrivateFormat.TraditionalOpenSSL,
                              serialization.NoEncryption()))


def main() -> None:
    post("/moto-api/reset")
    post("/moto-api/seed?a=42")
    kms = client("kms")
    wrapping = kms.create_key(KeySpec="RSA_2048", KeyUsage="ENCRYPT_DECRYPT",
                              Description="wraps payment data keys")["KeyMetadata"]["KeyId"]
    kms.create_alias(AliasName="alias/payments-wrapping", TargetKeyId=wrapping)
    signing = kms.create_key(KeySpec="ECC_NIST_P256", KeyUsage="SIGN_VERIFY",
                             Description="signs release artefacts")["KeyMetadata"]["KeyId"]
    kms.create_alias(AliasName="alias/release-signing", TargetKeyId=signing)
    kms.create_key(KeySpec="SYMMETRIC_DEFAULT", KeyUsage="ENCRYPT_DECRYPT",
                   Description="not at risk; must not be reported")

    pem, private = certificate()
    arn = client("acm").import_certificate(Certificate=pem, PrivateKey=private)["CertificateArn"]

    ec2 = client("ec2")
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    subnets = [ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.0.{n}.0/24",
                                 AvailabilityZone=f"{REGION}{zone}")["Subnet"]["SubnetId"]
               for n, zone in enumerate("ab")]
    elb = client("elbv2")
    balancer = elb.create_load_balancer(Name="shop", Subnets=subnets, Scheme="internet-facing",
                                        Type="application")["LoadBalancers"][0]["LoadBalancerArn"]
    group = elb.create_target_group(Name="shop", Protocol="HTTP", Port=80,
                                    VpcId=vpc)["TargetGroups"][0]["TargetGroupArn"]
    for port, policy in ((443, "ELBSecurityPolicy-2016-08"),
                         (8443, "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09")):
        elb.create_listener(LoadBalancerArn=balancer, Protocol="HTTPS", Port=port,
                            SslPolicy=policy, Certificates=[{"CertificateArn": arn}],
                            DefaultActions=[{"Type": "forward", "TargetGroupArn": group}])
    print(f"aws emulator seeded: keys {wrapping} {signing}, certificate {arn.rsplit('/', 1)[-1]}")


if __name__ == "__main__":
    main()
```

In `lab/up.sh`, add before the final `"$here/compose.sh" ps` line:

```sh
# Seed the AWS emulator (a fixed random seed keeps resource ids stable).
(cd "$here/.." && VIRTUAL_ENV= uv run python lab/aws/seed.py)
```

- [ ] **Step 3: Start it and read the ids**

Run: `lab/up.sh`
Expected: the `aws` container is healthy and the last lines include `aws emulator seeded: keys <id1> <id2>, certificate <id3>`.

Run `lab/up.sh` a second time.
Expected: the same three ids. If they differ, the seed call is not taking effect: stop and find out why before going on (the baseline depends on it).

- [ ] **Step 4: Write the failing lab tests and ground truth**

In `engagements/lab/engagement.yaml`, add under `scope` (after `kubernetes`) and extend `collectors`:

```yaml
  aws:
    - account: "123456789012"
      region: us-east-1
      endpoint_url: "http://127.0.0.1:15000"
```

`collectors: [code, tls, ldap, k8s, aws]`

Append to `evals/ground_truth.yaml` five items, using the three ids printed in Step 3 for `<id1>`, `<id2>`, `<id3>` (follow the file's existing field layout exactly):

```yaml
  - id: gt-aws-kms-wrapping-key
    collector: aws
    location: aws/123456789012/us-east-1/kms/key/<id1>
    algorithm: RSA
    key_size: 2048
    quantum_risk: hndl

  - id: gt-aws-kms-signing-key
    collector: aws
    location: aws/123456789012/us-east-1/kms/key/<id2>
    algorithm: ECDSA
    key_size: 256
    quantum_risk: signature

  - id: gt-aws-acm-certificate
    collector: aws
    location: aws/123456789012/us-east-1/acm/certificate/<id3>
    algorithm: RSA
    key_size: 2048
    quantum_risk: signature

  - id: gt-aws-listener-classical
    collector: aws
    location: aws/123456789012/us-east-1/elb/shop/listener/443/key-exchange
    algorithm: ECDH
    quantum_risk: hndl

  - id: gt-aws-listener-hybrid
    collector: aws
    location: aws/123456789012/us-east-1/elb/shop/listener/8443/key-exchange
    algorithm: X25519MLKEM768
    quantum_risk: hybrid
```

Append to `tests/test_lab_e2e.py`:

```python


def test_aws_findings_join_the_same_graph_report_and_cbom(tmp_path):
    from pqc import graph
    from pqc.cbom import build_cbom
    from pqc.report import build_report
    from pqc.scoring import rank, score_findings

    engagement = load_engagement(Path("engagements/lab/engagement.yaml"))
    policy = load_policy(engagement.policy_profile)
    result = run(engagement, policy, only=["aws"])
    assert result.ok, result.surfaces
    prefix = "aws/123456789012/us-east-1"
    found = {f.asset.location.removeprefix(prefix + "/").split("/")[0]: 0 for f in result.findings}
    assert set(found) == {"kms", "acm", "elb"} and len(result.findings) == 5
    scored = rank(score_findings(result.findings, policy))
    assert scored[0].asset.location == f"{prefix}/elb/shop/listener/443/key-exchange"

    db = tmp_path / "graph.db"
    graph.build(db, scored)
    exposed = [row[0] for row in graph.run_query(db, "internet-classical-kex")[1]]
    assert exposed == [f"{prefix}/elb/shop/listener/443/key-exchange"]
    certificate = next(f.asset.location for f in scored if "/acm/" in f.asset.location)
    dependants = [row[0] for row in graph.run_query(db, "depends-on", certificate)[1]]
    assert f"{prefix}/elb/shop/listener/443/key-exchange" in dependants

    cbom = build_cbom(scored, result.run_id)
    assert len(cbom["components"]) == 5
    text = build_report(engagement, scored, result.surfaces)
    assert "elb/shop/listener/443/key-exchange" in text
```

Match the helper names to the file: it already builds a graph and a report in other tests (`lab_graph` fixture, `locations(...)`). Use the same calls those tests use for `graph.build`, `graph.run_query`, `build_report` and the surfaces argument; if a signature differs from the above, follow the file and record a ruling.

In `tests/test_evaluate.py`, change the three `22` counts to `27` and add `"aws"` to the expected collector set. In `tests/test_lab_e2e.py`, the `owners-by-risk` test's count of findings at risk rises by four (two keys, one certificate, one classical listener): change `18` to `22`.

- [ ] **Step 5: Run them**

Run: `uv run pytest -m lab -q -k "aws_findings"`
Expected: PASS (the collector exists already; this test pins the "no downstream change" exit check). If it fails, the failure is the finding: fix the collector, not the downstream code.

Run: `uv run pqc run engagements/lab/engagement.yaml --no-model && uv run pqc eval engagements/lab/engagement.yaml`
Expected: ten surfaces `ok`, `27 findings written`, and an `aws` row `5 5 100% 5 100%` with overall recall and precision 100%.

- [ ] **Step 6: Accept the new findings into the baseline**

```bash
uv run pqc drift engagements/lab/engagement.yaml
uv run pqc drift engagements/lab/engagement.yaml --accept
uv run pqc drift engagements/lab/engagement.yaml
```

Expected: first `FAIL`, listing five new findings (four at quantum risk, one hybrid); then `baseline written ... 27 findings`, then `no differences from the baseline` and `PASS`.

Check the baseline holds no key material: `grep -c "BEGIN\|AAAA" engagements/lab/baseline/cbom.json` prints `0`.

- [ ] **Step 7: Run everything**

Run: `uv run pytest -q` and `uv run pytest -m lab -q`
Expected: PASS.

- [ ] **Step 8: Commit**

```bash
git add lab/docker-compose.yml lab/aws/seed.py lab/up.sh engagements/lab evals/ground_truth.yaml tests/test_lab_e2e.py tests/test_evaluate.py
git commit -m "Add an AWS emulator to the lab, seeded with keys, a certificate and two listeners"
```

---

### Task 5: Documentation, blueprint and the kickoff skill

**Files:**
- Modify: `README.md`, `blueprint/discovery-guide.md`, `blueprint/adoption-guide.md`, `blueprint/tiers.md`, `skills/skills/pqc-engagement/SKILL.md`, `tests/test_skill_evals.py`, `tests/test_blueprint.py`

**Interfaces:**
- Consumes: everything above.

- [ ] **Step 1: Write the failing checks**

Append to `tests/test_blueprint.py`:

```python


def test_the_blueprint_describes_the_aws_collector_and_its_gaps():
    rows = [line for line in read("discovery-guide.md").splitlines()
            if line.startswith("| Cloud provider services")]
    assert len(rows) == 1 and "`aws` collector" in rows[0]
    assert "CloudFront" in rows[0] and "Classic" in rows[0]
    credentials = sections(read("adoption-guide.md"))["Read-only credentials"]
    row = next(line for line in credentials.splitlines() if line.startswith("| `aws`"))
    for action in ("kms:ListKeys", "kms:DescribeKey", "acm:DescribeCertificate",
                   "elasticloadbalancing:DescribeListeners", "sts:GetCallerIdentity"):
        assert action in row, action
    assert "stretch goal" not in read("discovery-guide.md")
```

Append to `tests/test_skill_evals.py`:

```python


KICKOFF_CLOUD = """Kickoff notes, Juniper Logistics (fictional). Four teams on one platform.
- Our AWS sandbox account 123456789012, region us-east-1. The cloud lead approved a
  read-only inventory using the profile named pqc-readonly.
- A second AWS account, 210987654321, belongs to our parent company. Not ours to scan.
- Legal: estate information may be sent to our contracted external model.
Produce the engagement file."""


def test_kickoff_scopes_an_aws_account_by_profile(session):
    import yaml

    from pqc.agents import AgentCall
    from pqc.engagement import Engagement

    output = session[0](AgentCall(skill="pqc-engagement", prompt=KICKOFF_CLOUD,
                                  schema=KICKOFF_SCHEMA, roots=(), label="kickoff-cloud"))
    print(output["engagement_yaml"])
    engagement = Engagement.model_validate(yaml.safe_load(output["engagement_yaml"]))
    assert engagement.targets("aws") == [{"account": "123456789012", "region": "us-east-1",
                                          "profile": "pqc-readonly", "endpoint_url": None}]
    assert engagement.collectors == ["aws"] and engagement.model_mode == "on"
    assert "210987654321" not in output["engagement_yaml"]
    assert "210987654321" in " ".join(item["target"] for item in output["excluded"])
```

Run: `uv run pytest tests/test_blueprint.py -q -k aws`
Expected: FAIL.

Run: `uv run pytest tests/test_skill_evals.py -m model -q -k "aws_account"`
Expected: FAIL. The skill does not know the `aws` scope kind. Note how it fails.

- [ ] **Step 2: Update the kickoff skill**

In `skills/skills/pqc-engagement/SKILL.md`, add to the file example under `scope`, after the `kubernetes` entry:

```yaml
  aws:
    - {account: "123456789012", region: "us-east-1", profile: "name"}
```

and add `aws` is read by `aws` to the sentence that maps scope kinds to collectors. Add one sentence after it: an AWS target names the account, the region and the profile to use; credentials never go in the file. Keep the body at or under 500 words; trim elsewhere if needed.

Run three times: `uv run pytest tests/test_skill_evals.py -m model -q -k kickoff`
Expected: PASS all three times (five kickoff evals).

- [ ] **Step 3: Update the blueprint**

- `blueprint/discovery-guide.md`, the "Cloud provider services" row: Covered by "The `aws` collector: customer-managed asymmetric KMS keys, ACM certificates, and Application and Network Load Balancer listener policies"; Gap "Other providers; CloudFront, API Gateway and Classic Load Balancers; symmetric keys are left out as not at risk; a listener's key exchange is inferred from its policy name, not observed".
- `blueprint/adoption-guide.md`, the credentials table, one new row:
  `| \`aws\` | Key specs and usage of customer-managed KMS keys, ACM certificate metadata, load balancer listener policies | A role limited to \`sts:GetCallerIdentity\`, \`kms:ListKeys\`, \`kms:ListAliases\`, \`kms:DescribeKey\`, \`acm:ListCertificates\`, \`acm:DescribeCertificate\`, \`elasticloadbalancing:DescribeLoadBalancers\`, \`elasticloadbalancing:DescribeListeners\` | Key material, certificate bodies, data; any other account |`
  and a paragraph after the table: the collector checks the caller's account against the engagement before it reads, issues only those calls, and is reached through a named profile; the lab uses a local emulator and no AWS account. In "Known limits", replace the line that says there are no cloud services with one that names hardware and data at rest only, and add "**One provider.** The cloud collector reads AWS only."
- `blueprint/tiers.md`: in the Collectors row, Large stays "All"; Medium gains `aws` after `k8s`.
- `blueprint/README.md`, "What this does not cover": no change (it lists hardware, data at rest, suppliers).

The name check in `tests/test_blueprint.py` treats backticked hyphen-free words freely, but IAM actions contain a colon and pass. If it rejects any new backticked name, add the name to `OTHER_NAMES` only if it is real.

- [ ] **Step 4: Update the README**

- Status paragraph: "Step 6 of 6: the engine (collectors for code, TLS, LDAP, Kubernetes and AWS; CBOM, graph, scoring, drift check), six skills, and a migration blueprint for small, medium and large organisations."
- Requirements: no new host tool. Add to the Docker line that the lab also runs an AWS emulator.
- "What the lab contains" table, one new row: `| AWS emulator (\`127.0.0.1:15000\`) | An RSA-2048 KMS key used for encryption, an ECDSA P-256 signing key, an RSA certificate in ACM, a load balancer with one classical and one hybrid listener policy |`
- Safety list, three new lines: the AWS collector checks that the credentials belong to the account named in the engagement file before reading; it can issue only a fixed list of read-only calls, none of which returns key material; the lab's AWS target is a local emulator, and an emulator endpoint must be a loopback address.
- The engagements table: `engagements/lab/engagement.yaml` collectors become `code, tls, ldap, k8s, aws`.

- [ ] **Step 5: Run everything**

Run: `uv run pytest -q`, `uv run pytest -m lab -q`, `uv run pytest -m model -q`
Expected: PASS.

Run: `uv run pqc validate engagements/lab/engagement.yaml`
Expected: an `aws: 1 target` block with the account, region and emulator endpoint, and `Nothing was contacted.`

- [ ] **Step 6: Commit**

```bash
git add README.md blueprint skills/skills/pqc-engagement tests/test_blueprint.py tests/test_skill_evals.py
git commit -m "Document the AWS collector; the kickoff skill can scope an AWS account"
```

---

## Exit check

- `uv run pytest -q`, `-m lab` and `-m model` pass.
- `git diff --stat master -- pqc/engine.py pqc/cbom.py pqc/graph.py pqc/scoring.py pqc/report.py pqc/drift.py policy/` is empty: AWS findings reached the graph, report, CBOM and drift check with no downstream change.
- `pqc eval` reports the `aws` collector at 100% recall and precision on five seeded items.
- The nightly workflow needs no change: `lab/up.sh` starts and seeds the emulator.
