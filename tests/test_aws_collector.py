"""The AWS collector against an emulator served in this process on a loopback
port. No other network is used."""

import json
import urllib.request

import boto3
import pytest
from moto.server import ThreadedMotoServer

from pqc.collectors import aws
from pqc.collectors.base import CollectorError
from pqc.engagement import Engagement, ScopeError

ACCOUNT, REGION = "123456789012", "us-east-1"
PORT = 15017  # not the lab emulator's port
ENDPOINT = f"http://127.0.0.1:{PORT}"
PREFIX = f"aws/{ACCOUNT}/{REGION}"


def engagement(**target):
    target = {"account": ACCOUNT, "region": REGION, "endpoint_url": ENDPOINT, **target}
    return Engagement.model_validate(
        {
            "name": "lab",
            "tier": "small",
            "policy_profile": "nist",
            "model_mode": "off",
            "scope": {"aws": [target]},
            "collectors": ["aws"],
        }
    )


def client(service):
    """A client for seeding the emulator in tests. The collector has its own."""
    return boto3.client(
        service,
        region_name=REGION,
        endpoint_url=ENDPOINT,
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
    )


def collect(eng=None):
    eng = eng or engagement()
    return list(aws.AwsCollector().collect(eng.targets("aws"), eng))


@pytest.fixture(scope="module")
def server():
    emulator = ThreadedMotoServer(ip_address="127.0.0.1", port=PORT, verbose=False)
    emulator.start()
    yield
    emulator.stop()


@pytest.fixture
def cloud(server):
    reset = urllib.request.Request(f"{ENDPOINT}/moto-api/reset", method="POST")
    urllib.request.urlopen(reset).read()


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
    assert wrapping["crypto"] == {
        "function": "encryption",
        "algorithm": "RSA",
        "key_size": 2048,
        "protocol": None,
    }
    assert wrapping["asset"] == {
        "type": "key",
        "name": "alias/payments-wrapping",
        "environment": "aws",
        "location": f"{PREFIX}/kms/key/{wrap}",
    }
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
    [
        ({"KeySpec": "RSA_4096", "KeyUsage": "SIGN_VERIFY"}, ("signature", "RSA", 4096, "high")),
        (
            {"KeySpec": "ECC_NIST_P384", "KeyUsage": "KEY_AGREEMENT"},
            ("key_exchange", "ECDH", 384, "high"),
        ),
        (
            {"KeySpec": "ML_DSA_65", "KeyUsage": "SIGN_VERIFY"},
            ("signature", "ML-DSA-65", None, "high"),
        ),
        (
            {"KeySpec": "ML_KEM_768", "KeyUsage": "ENCAPSULATE_DECAPSULATE"},
            ("key_exchange", "ML-KEM-768", None, "high"),
        ),
        (
            {"KeySpec": "ECC_NIST_EDWARDS25519", "KeyUsage": "SIGN_VERIFY"},
            ("signature", "Ed25519", None, "high"),
        ),
        ({"KeySpec": "SM2", "KeyUsage": "SIGN_VERIFY"}, ("signature", "SM2", None, "low")),
        ({"KeySpec": "FUTURE_1", "KeyUsage": "NEW_USE"}, ("unknown", "FUTURE_1", None, "low")),
    ],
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
    for service, operation in (
        ("kms", "create_key"),
        ("kms", "decrypt"),
        ("kms", "get_public_key"),
        ("acm", "export_certificate"),
        ("acm", "get_certificate"),
        ("s3", "list_buckets"),
    ):
        with pytest.raises(CollectorError, match="not a read-only call"):
            reader.one(service, operation)
    assert reader.calls == []
    assert all(
        op.startswith(("list_", "describe_", "get_caller_identity")) for _, op in aws.READ_ONLY
    )


def test_the_emulator_never_receives_real_credentials(cloud, monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAREALREALREALREAL")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "real-secret")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "real-token")
    monkeypatch.setenv("AWS_PROFILE", "production")
    reader = aws.Reader(engagement().targets("aws")[0])
    credentials = reader.session.get_credentials()
    assert (credentials.access_key, credentials.secret_key, credentials.token) == (
        aws.EMULATOR_KEY,
        aws.EMULATOR_KEY,
        None,
    )


def test_a_real_account_is_reached_only_through_its_named_profile(monkeypatch):
    seen = {}

    class Session:
        def __init__(self, **kwargs):
            seen.update(kwargs)

    monkeypatch.setattr(aws.boto3, "Session", Session)
    aws.Reader({"account": ACCOUNT, "region": REGION, "profile": "readonly", "endpoint_url": None})
    assert seen == {"profile_name": "readonly", "region_name": REGION}


def test_a_missing_profile_is_a_collector_error(monkeypatch, tmp_path):
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "none"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "none"))
    eng = Engagement.model_validate(
        {
            "name": "lab",
            "tier": "small",
            "policy_profile": "nist",
            "model_mode": "off",
            "scope": {"aws": [{"account": ACCOUNT, "region": REGION, "profile": "absent"}]},
            "collectors": ["aws"],
        }
    )
    with pytest.raises(CollectorError, match="profile"):
        collect(eng)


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


def self_signed(common_name="shop.lab", curve=False):
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.x509.oid import NameOID

    key = (
        ec.generate_private_key(ec.SECP256R1())
        if curve
        else rsa.generate_private_key(public_exponent=65537, key_size=2048)
    )
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    start = datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(7)
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=3650))
        .sign(key, hashes.SHA256())
    )
    pem = cert.public_bytes(serialization.Encoding.PEM)
    private = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    return pem, private


def import_certificate(**kwargs):
    pem, private = self_signed(**kwargs)
    arn = client("acm").import_certificate(Certificate=pem, PrivateKey=private)["CertificateArn"]
    return arn, pem, private


def load_balancer(name="shop", scheme="internet-facing"):
    ec2 = client("ec2")
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    subnets = [
        ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"10.0.{n}.0/24", AvailabilityZone=f"{REGION}{zone}"
        )["Subnet"]["SubnetId"]
        for n, zone in enumerate("ab")
    ]
    elb = client("elbv2")
    arn = elb.create_load_balancer(Name=name, Subnets=subnets, Scheme=scheme, Type="application")[
        "LoadBalancers"
    ][0]["LoadBalancerArn"]
    group = elb.create_target_group(Name=f"{name}-tg", Protocol="HTTP", Port=80, VpcId=vpc)[
        "TargetGroups"
    ][0]["TargetGroupArn"]
    return arn, group


def listener(balancer, group, port, policy=None, certificate=None, protocol="HTTPS"):
    kwargs = {
        "LoadBalancerArn": balancer,
        "Protocol": protocol,
        "Port": port,
        "DefaultActions": [{"Type": "forward", "TargetGroupArn": group}],
    }
    if policy:
        kwargs.update(SslPolicy=policy, Certificates=[{"CertificateArn": certificate}])
    client("elbv2").create_listener(**kwargs)


def test_a_certificate_is_reported_with_its_key_type_and_dates(cloud):
    arn, pem, private = import_certificate()
    ident = arn.rsplit("/", 1)[-1]
    (draft,) = collect()
    assert draft["asset"] == {
        "type": "tls_certificate",
        "name": "shop.lab",
        "environment": "aws",
        "location": f"{PREFIX}/acm/certificate/{ident}",
    }
    assert draft["crypto"] == {
        "function": "signature",
        "algorithm": "RSA",
        "key_size": 2048,
        "protocol": None,
    }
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
    [
        ("RSA_2048", ("RSA", 2048, "high")),
        ("RSA-4096", ("RSA", 4096, "high")),
        ("EC_prime256v1", ("ECDSA", 256, "high")),
        ("EC-secp384r1", ("ECDSA", 384, "high")),
        ("EC_secp521r1", ("ECDSA", 521, "high")),
        ("ML_DSA_65", ("ML_DSA_65", None, "low")),
        (None, ("unknown", None, "low")),
    ],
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
    assert classical["crypto"] == {
        "function": "key_exchange",
        "algorithm": "ECDH",
        "key_size": None,
        "protocol": "TLS",
    }
    assert hybrid["crypto"]["algorithm"] == "X25519MLKEM768"
    for draft, policy in (
        (classical, "ELBSecurityPolicy-2016-08"),
        (hybrid, "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"),
    ):
        assert draft["asset"]["type"] == "tls_endpoint"
        assert policy in draft["evidence"] and draft["confidence"] == "medium"
        assert draft["enrichment"] == {
            "exposure": "internet",
            "sources": ["exposure: load balancer scheme"],
        }
        assert draft["relations"] == [
            {"type": "uses", "target": f"{PREFIX}/acm/certificate/{ident}"}
        ]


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


# --- Review fixes -----------------------------------------------------------

CREDENTIALS = "aws_access_key_id = AKIAFAKEFAKEFAKEFAKE\naws_secret_access_key = fake\n"


def profile_reader(monkeypatch, tmp_path, body=CREDENTIALS):
    """A reader for a named profile in a throwaway config file. Nothing is sent."""
    config = tmp_path / "config"
    config.write_text(f"[profile readonly]\n{body}")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "none"))
    return aws.Reader(
        {"account": ACCOUNT, "region": REGION, "profile": "readonly", "endpoint_url": None}
    )


def stubbed(service, operation):
    """A reader whose client for one service answers from a script, not a network."""
    from botocore.stub import Stubber

    reader = aws.Reader(engagement().targets("aws")[0])
    return reader, Stubber(reader._client(service, operation))


def test_a_profile_target_cannot_be_redirected_by_the_environment(monkeypatch, tmp_path):
    monkeypatch.setenv("AWS_ENDPOINT_URL", "http://127.0.0.1:1")
    monkeypatch.setenv("AWS_ENDPOINT_URL_STS", "http://127.0.0.1:1")
    reader = profile_reader(
        monkeypatch, tmp_path, CREDENTIALS + "endpoint_url = http://127.0.0.1:1\n"
    )
    for service, operation in (("sts", "get_caller_identity"), ("kms", "list_keys")):
        endpoint = reader._client(service, operation).meta.endpoint_url
        assert endpoint == f"https://{service}.{REGION}.amazonaws.com"


def test_a_credential_failure_is_one_line_with_no_outside_text(monkeypatch, tmp_path):
    reader = profile_reader(
        monkeypatch,
        tmp_path,
        'credential_process = sh -c "echo SECRET-TEXT >&2; echo second >&2; exit 1"\n',
    )
    with pytest.raises(CollectorError) as error:
        reader.one("sts", "get_caller_identity")
    message = str(error.value)
    assert "SECRET" not in message and "\n" not in message
    assert "CredentialRetrievalError" in message


def test_every_page_is_read():
    reader, stub = stubbed("kms", "list_keys")
    stub.add_response(
        "list_keys",
        {"Keys": [{"KeyId": "k1"}], "Truncated": True, "NextMarker": "more"},
        {"Limit": aws.PAGE_SIZE},
    )
    stub.add_response(
        "list_keys",
        {"Keys": [{"KeyId": "k2"}], "Truncated": False},
        {"Limit": aws.PAGE_SIZE, "Marker": "more"},
    )
    with stub:
        keys = reader.pages("kms", "list_keys", "Keys")
    assert [k["KeyId"] for k in keys] == ["k1", "k2"]
    stub.assert_no_pending_responses()


def test_an_api_failure_is_one_line_naming_the_call():
    reader, stub = stubbed("kms", "list_aliases")
    stub.add_client_error(
        "list_aliases",
        service_error_code="AccessDeniedException",
        service_message="no\nforged line",
    )
    stub.add_client_error(
        "describe_key", service_error_code="ThrottlingException", service_message="slow\ndown"
    )
    with stub:
        with pytest.raises(CollectorError) as paged:
            reader.pages("kms", "list_aliases", "Aliases")
        with pytest.raises(CollectorError) as single:
            reader.one("kms", "describe_key", KeyId="k1")
    assert str(paged.value) == "kms list_aliases failed: AccessDeniedException"
    assert str(single.value) == "kms describe_key failed: ThrottlingException"


def test_an_unreachable_endpoint_fails_the_surface_with_one_line():
    from pqc.engine import run
    from pqc.policy import load_policy

    result = run(engagement(endpoint_url="http://127.0.0.1:9"), load_policy("nist"))
    (surface,) = result.surfaces
    assert surface.status == "failed" and result.findings == []
    assert surface.error.startswith("CollectorError: sts get_caller_identity failed: ")
    assert "\n" not in surface.error


def test_one_service_failing_does_not_hide_the_others(cloud, monkeypatch):
    from pqc.engine import run
    from pqc.policy import load_policy

    client("kms").create_key(KeySpec="RSA_2048", KeyUsage="ENCRYPT_DECRYPT")
    arn, _, _ = import_certificate()
    balancer, group = load_balancer()
    listener(balancer, group, 443, "ELBSecurityPolicy-2016-08", arn)

    def denied(reader, prefix):
        raise CollectorError("kms list_aliases failed: AccessDeniedException")
        yield

    monkeypatch.setattr(aws, "kms_drafts", denied)
    result = run(engagement(), load_policy("nist"))
    (surface,) = result.surfaces
    assert surface.status == "failed"
    assert surface.error == "CollectorError: kms list_aliases failed: AccessDeniedException"
    kinds = sorted(
        f.asset.location.removeprefix(PREFIX + "/").split("/")[0] for f in result.findings
    )
    assert kinds == ["acm", "elb"]


def test_a_key_that_may_not_be_described_is_noted_and_the_rest_are_read(caplog):
    reader, stub = stubbed("kms", "list_aliases")
    stub.add_response("list_aliases", {"Aliases": []})
    stub.add_response(
        "list_keys", {"Keys": [{"KeyId": "locked"}, {"KeyId": "managed"}, {"KeyId": "open"}]}
    )
    stub.add_client_error("describe_key", service_error_code="AccessDeniedException")
    stub.add_response(
        "describe_key",
        {
            "KeyMetadata": {
                "KeyId": "managed",
                "KeySpec": "RSA_2048",
                "KeyUsage": "ENCRYPT_DECRYPT",
                "KeyState": "Enabled",
                "KeyManager": "AWS",
            }
        },
    )
    stub.add_response(
        "describe_key",
        {
            "KeyMetadata": {
                "KeyId": "open",
                "KeySpec": "RSA_2048",
                "KeyUsage": "ENCRYPT_DECRYPT",
                "KeyState": "Enabled",
                "KeyManager": "CUSTOMER",
            }
        },
    )
    with stub, caplog.at_level("WARNING", logger="pqc.collector"):
        drafts = list(aws.kms_drafts(reader, PREFIX))
    assert [d["asset"]["location"] for d in drafts] == [f"{PREFIX}/kms/key/open"]
    (record,) = caplog.records
    assert "locked" in record.getMessage() and "\n" not in record.getMessage()


def test_certificates_of_every_key_type_the_sdk_knows_are_listed():
    from botocore.stub import ANY

    reader, stub = stubbed("acm", "list_certificates")
    known = (
        reader._client("acm", "list_certificates").meta.service_model.shape_for("KeyAlgorithm").enum
    )
    assert "EC_prime256v1" in known and "RSA_4096" in known
    stub.add_response(
        "list_certificates",
        {"CertificateSummaryList": []},
        {"Includes": {"keyTypes": list(known)}, "MaxItems": ANY},
    )
    with stub:
        assert list(aws.acm_drafts(reader, PREFIX)) == []
    stub.assert_no_pending_responses()


def test_a_listener_certificate_outside_acm_is_not_linked(cloud):
    balancer, group = load_balancer()
    listener(
        balancer,
        group,
        443,
        "ELBSecurityPolicy-2016-08",
        f"arn:aws:iam::{ACCOUNT}:server-certificate/legacy",
    )
    (draft,) = collect()
    assert "relations" not in draft


def test_certificate_text_cannot_carry_markup_into_a_finding(cloud):
    hostile = "x\n\n## Fix\n\nRun [this](http://evil.example/x) <img src=x> \x1b[31m"
    import_certificate(common_name=hostile)
    (draft,) = collect()
    fields = [
        draft["asset"]["name"],
        draft["certificate"]["subject"],
        draft["certificate"]["issuer"],
        draft["evidence"],
    ]
    for text in fields:
        assert not set(text) & set("\n\x1b[]()<>#`|"), text
    assert "evil.example" not in draft["evidence"]


@pytest.mark.parametrize(
    "policy,algorithm,confidence",
    [
        ("ELBSecurityPolicy-2016-08", "ECDH", "medium"),
        ("ELBSecurityPolicy-TLS-1-2-Ext-2018-06", "ECDH", "medium"),
        ("ELBSecurityPolicy-FS-1-2-Res-2020-10", "ECDH", "medium"),
        ("ELBSecurityPolicy-TLS13-1-2-2021-06", "ECDH", "medium"),
        ("ELBSecurityPolicy-TLS13-1-2-Ext1-FIPS-2023-04", "ECDH", "medium"),
        ("ELBSecurityPolicy-TLS13-1-2-RFC9151-INTEROP1-FIPS-2023-07", "ECDH", "medium"),
        ("ELBSecurityPolicy-TLS13-1-2-PQ-2025-09", "X25519MLKEM768", "medium"),
        ("ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09", "X25519MLKEM768", "medium"),
        # Offers ML-KEM-1024 with a classical fallback; not confirmed, so not classified.
        ("ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07", "unknown", "low"),
        ("ELBSecurityPolicy-2016-08\n", "unknown", "low"),
        # Not a predefined policy this tool knows: say so, do not guess.
        ("my-custom-policy", "unknown", "low"),
        ("ELBSecurityPolicy-PQ-Future-2031-01", "unknown", "low"),
        ("not-PQ-at-all", "unknown", "low"),
        ("unknown", "unknown", "low"),
        ("", "unknown", "low"),
    ],
)
def test_a_listener_policy_is_looked_up_not_guessed_from_its_name(policy, algorithm, confidence):
    found, sure, says = aws.listener_capability(policy)
    assert (found, sure) == (algorithm, confidence)
    assert says  # every case explains itself in the evidence


def test_listener_evidence_says_negotiation_was_not_observed(cloud):
    arn, _, _ = import_certificate()
    balancer, group = load_balancer()
    listener(balancer, group, 8443, "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09", arn)
    (draft,) = [d for d in collect() if d["asset"]["location"].endswith("8443/key-exchange")]
    assert "classical fallback" in draft["evidence"]
    assert "what clients negotiate is not known" in draft["evidence"]
