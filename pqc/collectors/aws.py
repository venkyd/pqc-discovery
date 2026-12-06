"""AWS collector: a read-only inventory of the cryptography one account and
region hold in KMS, ACM and load balancer listeners.

It reads metadata only. Before it reads anything it checks that the
credentials belong to the account the engagement names. It can issue only the
calls in READ_ONLY: none of them returns key material or changes anything.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterable
from datetime import UTC, datetime

import boto3
import botocore.session
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from pqc.collectors.base import CollectorError, register
from pqc.engagement import Engagement

# Every call this collector may issue. Anything else is refused in code.
READ_ONLY = frozenset(
    {
        ("sts", "get_caller_identity"),
        ("kms", "list_keys"),
        ("kms", "describe_key"),
        ("kms", "list_aliases"),
        ("acm", "list_certificates"),
        ("acm", "describe_certificate"),
        ("elbv2", "describe_load_balancers"),
        ("elbv2", "describe_listeners"),
    }
)
# A local emulator is sent these, never the caller's real credentials.
EMULATOR_KEY = "testing"
PAGE_SIZE = 100
_CONFIG = Config(connect_timeout=5, read_timeout=20, retries={"max_attempts": 2})
# A real account is reached at AWS's own endpoints only: an endpoint override
# in the environment or the profile is ignored.
_REAL = _CONFIG.merge(Config(ignore_configured_endpoint_urls=True))
log = logging.getLogger("pqc.collector")


def _line(value: object) -> str:
    return "".join(ch if ch.isprintable() else "?" for ch in str(value))[:300]


def _text(value: object) -> str:
    """Text from the account (certificate names are free text) with anything
    that could act as markup or a control character replaced."""
    return re.sub(r"[^A-Za-z0-9 .,=*@:_/+-]", "?", str(value))[:200]


def _failure(service: str, operation: str, exc: Exception) -> CollectorError:
    """One line naming the call and the error code or type, never its message."""
    if isinstance(exc, ClientError):
        detail = exc.response.get("Error", {}).get("Code", "error")
    else:
        detail = type(exc).__name__
    error = CollectorError(f"{service} {operation} failed: {_line(detail)}")
    error.code = detail
    return error


class Reader:
    """Issues read-only calls for one target and records each one."""

    def __init__(self, target: dict):
        self.calls: list[tuple[str, str]] = []
        self.endpoint = target["endpoint_url"]
        try:
            if self.endpoint:
                # A session that ignores AWS_PROFILE, so nothing of the
                # caller's real configuration reaches the emulator.
                core = botocore.session.Session(session_vars={"profile": (None, None, None, None)})
                self.session = boto3.Session(
                    botocore_session=core,
                    region_name=target["region"],
                    aws_access_key_id=EMULATOR_KEY,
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
            try:
                # Creating a client resolves credentials, which can fail.
                self._clients[service] = self.session.client(
                    service,
                    endpoint_url=self.endpoint,
                    config=_CONFIG if self.endpoint else _REAL,
                )
            except (BotoCoreError, ValueError) as exc:
                raise _failure(service, operation, exc) from None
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
_ECC = {"ECC_NIST_P256": 256, "ECC_NIST_P384": 384, "ECC_NIST_P521": 521, "ECC_SECG_P256K1": 256}
_NAMED = {
    "ML_DSA_44": "ML-DSA-44",
    "ML_DSA_65": "ML-DSA-65",
    "ML_DSA_87": "ML-DSA-87",
    "ML_KEM_512": "ML-KEM-512",
    "ML_KEM_768": "ML-KEM-768",
    "ML_KEM_1024": "ML-KEM-1024",
    "ECC_NIST_EDWARDS25519": "Ed25519",
}
_USAGE = {
    "ENCRYPT_DECRYPT": "encryption",
    "SIGN_VERIFY": "signature",
    "KEY_AGREEMENT": "key_exchange",
    "ENCAPSULATE_DECAPSULATE": "key_exchange",
}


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
    elif spec in _NAMED:
        algorithm, size = _NAMED[spec], None
    else:
        algorithm, size, confidence = spec, None, "low"
    return {
        "function": function,
        "algorithm": algorithm,
        "key_size": size,
        "protocol": None,
    }, confidence


def kms_drafts(reader: Reader, prefix: str) -> Iterable[dict]:
    aliases: dict[str, str] = {}
    for alias in reader.pages("kms", "list_aliases", "Aliases"):
        if alias.get("TargetKeyId"):
            aliases.setdefault(alias["TargetKeyId"], alias["AliasName"])
    for entry in reader.pages("kms", "list_keys", "Keys"):
        key_id = entry["KeyId"]
        try:
            metadata = reader.one("kms", "describe_key", KeyId=key_id)["KeyMetadata"]
        except CollectorError as exc:
            if getattr(exc, "code", None) != "AccessDeniedException":
                raise
            # A key policy can deny this whatever the role allows.
            log.warning(
                "KMS key %s may not be described (access denied); it is not in the inventory",
                _text(key_id),
            )
            continue
        spec = str(metadata.get("KeySpec", ""))
        if metadata.get("KeyManager") != "CUSTOMER":
            continue  # AWS-managed: not the customer's to change
        if metadata.get("KeyState") in ("PendingDeletion", "PendingReplicaDeletion"):
            continue
        if spec == "SYMMETRIC_DEFAULT" or spec.startswith("HMAC_"):
            continue  # 256-bit symmetric and HMAC keys are not at quantum risk
        crypto, confidence = kms_crypto(metadata)
        yield {
            "asset": {
                "type": "key",
                "name": aliases.get(key_id, key_id),
                "environment": "aws",
                "location": f"{prefix}/kms/key/{key_id}",
            },
            "crypto": crypto,
            "evidence": (
                f"KMS key {key_id}: KeySpec {spec}, KeyUsage "
                f"{metadata.get('KeyUsage')}, state {metadata.get('KeyState')}"
            ),
            "confidence": confidence,
        }


def _acm_key_types(reader: Reader) -> list:
    """Every certificate key type the SDK knows. Without this filter the API
    lists only RSA 1024 and 2048 certificates; a type newer than the SDK is
    not listed at all."""
    client = reader._client("acm", "list_certificates")
    return list(client.meta.service_model.shape_for("KeyAlgorithm").enum)


_CURVES = {"prime256v1": 256, "secp384r1": 384, "secp521r1": 521}


def certificate_key(key_algorithm: str | None) -> tuple[str, int | None, str]:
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
    """The UTC date of a timestamp. The SDK returns local-time datetimes."""
    if isinstance(value, datetime):
        if value.tzinfo is not None:
            value = value.astimezone(UTC)
        return value.date().isoformat()
    return str(value)[:10]


def _certificate_location(prefix: str, arn: str) -> str:
    return f"{prefix}/acm/certificate/{arn.rsplit('/', 1)[-1]}"


def acm_drafts(reader: Reader, prefix: str) -> Iterable[dict]:
    key_types = _acm_key_types(reader)
    summaries = reader.pages(
        "acm", "list_certificates", "CertificateSummaryList", Includes={"keyTypes": key_types}
    )
    for summary in summaries:
        arn = summary["CertificateArn"]
        detail = reader.one("acm", "describe_certificate", CertificateArn=arn)["Certificate"]
        if not detail.get("NotAfter"):
            continue  # requested but never issued: there is no certificate yet
        algorithm, size, confidence = certificate_key(detail.get("KeyAlgorithm"))
        not_after = _day(detail["NotAfter"])
        yield {
            "asset": {
                "type": "tls_certificate",
                "name": _text(detail.get("DomainName") or arn.rsplit("/", 1)[-1]),
                "environment": "aws",
                "location": _certificate_location(prefix, arn),
            },
            "crypto": {
                "function": "signature",
                "algorithm": algorithm,
                "key_size": size,
                "protocol": None,
            },
            "certificate": {
                "not_before": _day(detail.get("NotBefore") or ""),
                "not_after": not_after,
                "issuer": _text(detail.get("Issuer") or "unknown"),
                "subject": _text(detail.get("Subject") or "unknown"),
            },
            "evidence": (
                f"ACM certificate {arn.rsplit('/', 1)[-1]}: KeyAlgorithm "
                f"{_text(detail.get('KeyAlgorithm'))}, not_after {not_after}"
            ),
            "confidence": confidence,
        }


# AWS's predefined load balancer security policies, by family of name. Source:
# "Security policies for your Application Load Balancer" and the Network Load
# Balancer page of the same name, read 2026-12-06. A name outside these families
# is reported as unknown rather than guessed at.
_TLS13 = r"TLS13-1-[0-3](-(Res|Ext[0-2]))?(-FIPS)?"
_HYBRID_POLICY = re.compile(rf"^ELBSecurityPolicy-{_TLS13}-PQ-\d{{4}}-\d{{2}}$")
_CNSA2_POLICY = re.compile(r"^ELBSecurityPolicy-TLS13-1-[23]-CNSA2-INTEROP\d-FIPS-PQ-\d{4}-\d{2}$")
_CLASSICAL_POLICY = re.compile(
    r"^ELBSecurityPolicy-("
    r"\d{4}-\d{2}"
    r"|TLS-1-[0-2](-Ext)?-\d{4}-\d{2}"
    r"|FS(-1-[12])?(-Res)?-\d{4}-\d{2}"
    rf"|{_TLS13}-\d{{4}}-\d{{2}}"
    r"|TLS13-1-[23](-Ext0)?-RFC9151(-INTEROP\d)?-FIPS-\d{4}-\d{2}"
    r")$"
)


def listener_capability(policy: str) -> tuple[str, str, str]:
    """Key exchange a listener's security policy offers: the algorithm to
    record, how sure that is, and the words for the evidence."""
    if _HYBRID_POLICY.match(policy):
        # X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024, on TLS 1.3 only.
        return (
            "X25519MLKEM768",
            "medium",
            "offers hybrid ML-KEM key exchange with a classical fallback",
        )
    if _CNSA2_POLICY.match(policy):
        return "ML-KEM-1024", "medium", "offers ML-KEM-1024 key exchange with a classical fallback"
    if _CLASSICAL_POLICY.match(policy):
        return "ECDH", "medium", "offers classical key exchange only"
    return (
        "unknown",
        "low",
        "is not a predefined policy this tool recognises, so what it offers could not be determined",
    )


def elb_drafts(reader: Reader, prefix: str) -> Iterable[dict]:
    for balancer in reader.pages("elbv2", "describe_load_balancers", "LoadBalancers"):
        name = balancer["LoadBalancerName"]
        exposure = "internet" if balancer.get("Scheme") == "internet-facing" else "internal"
        listeners = reader.pages(
            "elbv2", "describe_listeners", "Listeners", LoadBalancerArn=balancer["LoadBalancerArn"]
        )
        for item in listeners:
            if item.get("Protocol") not in ("HTTPS", "TLS"):
                continue
            policy = str(item.get("SslPolicy") or "unknown")
            algorithm, confidence, offers = listener_capability(policy)
            draft = {
                "asset": {
                    "type": "tls_endpoint",
                    "name": f"{name}:{item['Port']}",
                    "environment": "aws",
                    "location": f"{prefix}/elb/{name}/listener/{item['Port']}/key-exchange",
                },
                "crypto": {
                    "function": "key_exchange",
                    "algorithm": algorithm,
                    "key_size": None,
                    "protocol": "TLS",
                },
                "evidence": (
                    f"listener {item['Port']} of load balancer {name} uses security policy "
                    f"{_text(policy)}, which {offers}; inferred from the policy, no handshake "
                    "observed, so what clients negotiate is not known"
                ),
                "confidence": confidence,
                "enrichment": {"exposure": exposure, "sources": ["exposure: load balancer scheme"]},
            }
            certificates = [
                c["CertificateArn"]
                for c in item.get("Certificates", [])
                if ":acm:" in c.get("CertificateArn", "")
            ]
            if certificates:
                draft["relations"] = [
                    {"type": "uses", "target": _certificate_location(prefix, arn)}
                    for arn in certificates
                ]
            yield draft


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
            # Each service is read on its own, so a role that may not read one
            # still yields the others; the surface is then reported failed.
            failures = []
            for drafts in (kms_drafts, acm_drafts, elb_drafts):
                try:
                    yield from drafts(reader, prefix)
                except CollectorError as exc:
                    failures.append(str(exc))
            if failures:
                raise CollectorError("; ".join(failures))


register(AwsCollector())
