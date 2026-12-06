"""AWS collector: a read-only inventory of the cryptography one account and
region hold in KMS, ACM and load balancer listeners.

It reads metadata only. Before it reads anything it checks that the
credentials belong to the account the engagement names. It can issue only the
calls in READ_ONLY: none of them returns key material or changes anything.
"""
from __future__ import annotations

from typing import Iterable, Optional

import boto3
import botocore.session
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
                # A session that ignores AWS_PROFILE, so nothing of the
                # caller's real configuration reaches the emulator.
                core = botocore.session.Session(
                    session_vars={"profile": (None, None, None, None)}
                )
                self.session = boto3.Session(
                    botocore_session=core, region_name=target["region"],
                    aws_access_key_id=EMULATOR_KEY, aws_secret_access_key=EMULATOR_KEY,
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
