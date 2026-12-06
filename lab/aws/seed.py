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
