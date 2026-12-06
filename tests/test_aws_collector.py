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
    assert "kms list_aliases" in message and "AccessDeniedException" in message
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
