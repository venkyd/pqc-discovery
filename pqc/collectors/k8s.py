"""Kubernetes collector.

Reads, with an explicit kubeconfig and context and only in the namespaces the
engagement names:

- certificates in TLS secrets (the certificate field only; see SECRET_JSONPATH)
- cert-manager Certificate, Issuer and ClusterIssuer objects, when installed
- the service-account signing key, from the cluster's public JWKS endpoint
- crypto libraries in the images pods run, from a Syft SBOM

It issues read verbs only and never uses the machine's current context.
"""
from __future__ import annotations

import base64
import binascii
import json
import logging
import re
import shutil
import subprocess
from pathlib import Path
from typing import Iterable, Optional

from pqc.certs import certificate_draft, pem_certificates
from pqc.collectors.base import CollectorError, register
from pqc.engagement import Engagement

log = logging.getLogger("pqc.collector")

KUBECTL_TIMEOUT_SECONDS = 30
SYFT_TIMEOUT_SECONDS = 300
SYFT_IMAGE = "anchore/syft:v1.57.2"
READ_VERBS = {"get"}
# cert-manager keeps the secrets of cluster-scoped issuers in this namespace
# unless it was installed with a different --cluster-resource-namespace.
CLUSTER_ISSUER_NAMESPACE = "cert-manager"
# Prints only each secret's name and certificate. tls.key is never requested
# from kubectl's output, so private keys do not enter this process.
SECRET_JSONPATH = r'{range .items[*]}{.metadata.name}{"\t"}{.data.tls\.crt}{"\n"}{end}'
ISSUER_KINDS = ("ca", "selfSigned", "acme", "vault", "venafi")
LIBRARY_PACKAGES = [
    ("OpenSSL", re.compile(r"openssl|openssl-libs|libssl[\w.\-]*|libcrypto[\w.\-]*")),
]
_IMAGE_REFERENCE = re.compile(r"[A-Za-z0-9][\w./:@\-]*")
_EC_BITS = {"P-256": 256, "P-384": 384, "P-521": 521}
_DEFAULT_KEY_SIZE = {"RSA": 2048, "ECDSA": 256}


class KubectlError(CollectorError):
    pass


def kubectl(target: dict, args: list[str], namespace: Optional[str] = None) -> str:
    if not args or args[0] not in READ_VERBS:
        raise CollectorError(f"refusing kubectl {args[:1]}: the collector only issues read verbs")
    binary = shutil.which("kubectl")
    if not binary:
        raise CollectorError("kubectl not found on PATH")
    config = Path(target["kubeconfig"])
    if not config.is_file():
        raise CollectorError(f"kubeconfig {config} not found (for the lab, run lab/up.sh)")
    argv = [
        binary,
        f"--kubeconfig={config.resolve()}",
        f"--context={target['context']}",
        f"--request-timeout={KUBECTL_TIMEOUT_SECONDS}s",
    ]
    if namespace:
        argv.append(f"--namespace={namespace}")
    try:
        done = subprocess.run(
            argv + args, capture_output=True, text=True, timeout=KUBECTL_TIMEOUT_SECONDS + 10
        )
    except subprocess.TimeoutExpired:
        raise CollectorError(
            f"kubectl {' '.join(args[:2])} timed out after {KUBECTL_TIMEOUT_SECONDS}s"
        ) from None
    if done.returncode != 0:
        lines = (done.stderr or "").strip().splitlines()
        raise KubectlError(lines[-1][:300] if lines else f"kubectl exited {done.returncode}")
    return done.stdout


def _json(text: str) -> dict:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise CollectorError(f"kubectl did not return JSON: {exc}") from exc
    return data if isinstance(data, dict) else {}


def _items(data: dict) -> list[dict]:
    return data.get("items") or []


def secret_drafts(context: str, namespace: str, text: str) -> list[dict]:
    drafts = []
    for line in text.splitlines():
        name, _, encoded = line.partition("\t")
        if not name or not encoded.strip():
            continue
        try:
            decoded = base64.b64decode(encoded.strip(), validate=True).decode("ascii", "replace")
        except (binascii.Error, ValueError):
            log.warning("secret %s/%s: certificate data could not be decoded", namespace, name)
            continue
        base = f"k8s/{context}/ns/{namespace}/secret/{name}"
        for index, pem in enumerate(pem_certificates(decoded)):
            drafts.append(
                certificate_draft(
                    pem,
                    location=f"{base}/cert/{index}",
                    name=f"{namespace}/{name}",
                    environment="kubernetes",
                    described_as=f"{index} in secret {namespace}/{name}",
                )
            )
    return drafts


def link_ingresses(drafts: list[dict], context: str, namespace: str, ingresses: dict) -> None:
    """Record which Ingress each secret's certificates protect."""
    for ingress in _items(ingresses):
        name = ingress["metadata"]["name"]
        for entry in ingress.get("spec", {}).get("tls") or []:
            secret = entry.get("secretName")
            if not secret:
                continue
            prefix = f"k8s/{context}/ns/{namespace}/secret/{secret}/cert/"
            for draft in drafts:
                if draft["asset"]["location"].startswith(prefix):
                    draft.setdefault("relations", []).append(
                        {"type": "protects", "target": f"k8s/{context}/ns/{namespace}/ingress/{name}"}
                    )


def _issuer_location(context: str, namespace: Optional[str], name: str) -> str:
    if namespace is None:
        return f"k8s/{context}/clusterissuer/{name}"
    return f"k8s/{context}/ns/{namespace}/issuer/{name}"


def certificate_config_drafts(context: str, namespace: str, certificates: dict) -> list[dict]:
    """What cert-manager is asked to issue: the key type of every future renewal."""
    drafts = []
    for item in _items(certificates):
        name = item["metadata"]["name"]
        spec = item.get("spec", {})
        private_key = spec.get("privateKey") or {}
        explicit = "algorithm" in private_key
        algorithm = private_key.get("algorithm", "RSA")
        key_size = private_key.get("size", _DEFAULT_KEY_SIZE.get(algorithm))
        relations = []
        issuer = spec.get("issuerRef") or {}
        if issuer.get("name"):
            issuer_namespace = None if issuer.get("kind") == "ClusterIssuer" else namespace
            relations.append(
                {"type": "depends_on",
                 "target": _issuer_location(context, issuer_namespace, issuer["name"])}
            )
        if spec.get("secretName"):
            relations.append(
                {"type": "uses",
                 "target": f"k8s/{context}/ns/{namespace}/secret/{spec['secretName']}/cert/0"}
            )
        evidence = f"cert-manager Certificate {namespace}/{name} requests {algorithm}"
        if key_size:
            evidence += f" {key_size}"
        if not explicit:
            evidence += " (cert-manager default; spec.privateKey.algorithm is not set)"
        draft = {
            "asset": {
                "type": "certificate_config", "name": f"{namespace}/{name}",
                "environment": "kubernetes",
                "location": f"k8s/{context}/ns/{namespace}/certificate/{name}",
            },
            "crypto": {"function": "signature", "algorithm": algorithm, "key_size": key_size},
            "evidence": evidence,
            "confidence": "high" if explicit else "medium",
        }
        if relations:
            draft["relations"] = relations
        drafts.append(draft)
    return drafts


def issuer_drafts(
    context: str, namespace: Optional[str], issuers: dict, certs_by_location: dict[str, dict]
) -> list[dict]:
    """An issuer signs with its CA key. That key is visible only for CA issuers
    whose secret is in a scoped namespace; otherwise the algorithm is unknown."""
    drafts = []
    for item in _items(issuers):
        name = item["metadata"]["name"]
        spec = item.get("spec") or {}
        kind = next((k for k in ISSUER_KINDS if k in spec), "unknown")
        label = "ClusterIssuer" if namespace is None else f"Issuer {namespace}/"
        asset = {
            "type": "issuer",
            "name": name if namespace is None else f"{namespace}/{name}",
            "environment": "kubernetes",
            "location": _issuer_location(context, namespace, name),
        }
        ca_location = None
        if kind == "ca" and spec["ca"].get("secretName"):
            secret_namespace = namespace or CLUSTER_ISSUER_NAMESPACE
            ca_location = (
                f"k8s/{context}/ns/{secret_namespace}/secret/{spec['ca']['secretName']}/cert/0"
            )
        ca = certs_by_location.get(ca_location) if ca_location else None
        if ca and ca["crypto"]["algorithm"] != "unknown":
            drafts.append(
                {
                    "asset": asset,
                    "crypto": {
                        "function": "signature",
                        "algorithm": ca["crypto"]["algorithm"],
                        "key_size": ca["crypto"].get("key_size"),
                    },
                    "relations": [{"type": "uses", "target": ca_location}],
                    "evidence": (
                        f"{label}{name} is a ca issuer signing with the certificate in "
                        f"secret {secret_namespace}/{spec['ca']['secretName']}"
                    ),
                    "confidence": "high",
                }
            )
        else:
            drafts.append(
                {
                    "asset": asset,
                    "crypto": {"function": "signature", "algorithm": "unknown"},
                    "evidence": (
                        f"{label}{name} is a {kind} issuer; its signing algorithm is not "
                        "visible from the scoped namespaces"
                    ),
                    "confidence": "low",
                }
            )
    return drafts


def _rsa_bits(modulus: str) -> Optional[int]:
    try:
        raw = base64.urlsafe_b64decode(modulus + "=" * (-len(modulus) % 4))
    except (binascii.Error, ValueError):
        return None
    bits = int.from_bytes(raw, "big").bit_length()
    return bits or None


def jwks_drafts(context: str, jwks: dict) -> list[dict]:
    """The key that signs service-account tokens, from the public JWKS document."""
    drafts = []
    for index, key in enumerate(jwks.get("keys") or []):
        kty = key.get("kty")
        if kty == "RSA":
            algorithm, key_size = "RSA", _rsa_bits(str(key.get("n", "")))
        elif kty == "EC":
            algorithm, key_size = "ECDSA", _EC_BITS.get(key.get("crv"))
        elif kty == "OKP":
            algorithm, key_size = str(key.get("crv", "unknown")), None
        else:
            algorithm, key_size = "unknown", None
        known = algorithm != "unknown" and not (kty == "RSA" and key_size is None)
        drafts.append(
            {
                "asset": {
                    "type": "key", "name": "service-account-signing-key",
                    "environment": "kubernetes",
                    "location": f"k8s/{context}/service-account-issuer/key/{index}",
                },
                "crypto": {"function": "signature", "algorithm": algorithm, "key_size": key_size},
                "evidence": (
                    f"public JWKS key {index} of the service-account issuer, "
                    f"alg {key.get('alg', 'not stated')}"
                ),
                "confidence": "high" if known else "low",
            }
        )
    return drafts


def pod_images(context: str, namespace: str, pods: dict) -> dict[str, list[str]]:
    images: dict[str, list[str]] = {}
    for pod in _items(pods):
        location = f"k8s/{context}/ns/{namespace}/pod/{pod['metadata']['name']}"
        spec = pod.get("spec") or {}
        for container in (spec.get("initContainers") or []) + (spec.get("containers") or []):
            image = container.get("image")
            if image and location not in images.setdefault(image, []):
                images[image].append(location)
    return images


def library_drafts(image: str, sbom: dict, pod_locations: list[str]) -> list[dict]:
    drafts = []
    seen: set[str] = set()
    for artifact in sbom.get("artifacts") or []:
        package, version = artifact.get("name"), artifact.get("version")
        if not package or not version or package in seen:
            continue
        library = next((n for n, pattern in LIBRARY_PACKAGES if pattern.fullmatch(package)), None)
        if not library:
            continue
        seen.add(package)
        draft = {
            "asset": {
                "type": "library", "name": f"{package} {version}",
                "environment": "kubernetes",
                "location": f"image/{image}/library/{package}",
            },
            "crypto": {"function": "library", "algorithm": library},
            "library": {"name": library, "version": version, "package": package},
            "evidence": f"image {image} contains {package} {version} (Syft SBOM)",
            "confidence": "high",
        }
        if pod_locations:
            draft["relations"] = [{"type": "runs_in", "target": pod} for pod in pod_locations]
        drafts.append(draft)
    return sorted(drafts, key=lambda d: d["asset"]["location"])


def run_syft(image: str) -> dict:
    syft, docker = shutil.which("syft"), shutil.which("docker")
    if syft:
        argv = [syft, image, "-q", "-o", "syft-json"]
    elif docker:
        argv = [docker, "run", "--rm", SYFT_IMAGE, image, "-q", "-o", "syft-json"]
    else:
        raise CollectorError("neither syft nor docker found; images cannot be examined")
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=SYFT_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        raise CollectorError(f"syft timed out after {SYFT_TIMEOUT_SECONDS}s") from None
    if done.returncode != 0:
        lines = (done.stderr or "").strip().splitlines()
        raise CollectorError(lines[-1][:300] if lines else f"syft exited {done.returncode}")
    try:
        return json.loads(done.stdout)
    except json.JSONDecodeError as exc:
        raise CollectorError(f"syft did not return JSON: {exc}") from exc


def _cert_manager(target: dict, resource: str, namespace: Optional[str]) -> dict:
    """cert-manager objects, or nothing when cert-manager is not installed."""
    try:
        return _json(kubectl(target, ["get", resource, "-o", "json"], namespace))
    except KubectlError as exc:
        if "doesn't have a resource type" in str(exc):
            return {}
        raise


class K8sCollector:
    name = "k8s"
    scope_kind = "kubernetes"

    def collect(self, targets: list, engagement: Engagement) -> Iterable[dict]:
        for target in targets:
            engagement.require_in_scope("kubernetes", target)
            context = target["context"]
            cert_drafts: list[dict] = []
            config_drafts: list[dict] = []
            issuers: list[tuple[Optional[str], dict]] = []
            images: dict[str, list[str]] = {}

            for namespace in target["namespaces"]:
                secrets = secret_drafts(
                    context,
                    namespace,
                    kubectl(
                        target,
                        ["get", "secrets", "--field-selector=type=kubernetes.io/tls",
                         "-o", f"jsonpath={SECRET_JSONPATH}"],
                        namespace,
                    ),
                )
                link_ingresses(
                    secrets, context, namespace,
                    _json(kubectl(target, ["get", "ingresses.networking.k8s.io", "-o", "json"], namespace)),
                )
                cert_drafts += secrets
                config_drafts += certificate_config_drafts(
                    context, namespace,
                    _cert_manager(target, "certificates.cert-manager.io", namespace),
                )
                issuers.append((namespace, _cert_manager(target, "issuers.cert-manager.io", namespace)))
                pods = _json(kubectl(target, ["get", "pods", "-o", "json"], namespace))
                for image, locations in pod_images(context, namespace, pods).items():
                    images.setdefault(image, []).extend(locations)
            issuers.append((None, _cert_manager(target, "clusterissuers.cert-manager.io", None)))

            certs_by_location = {d["asset"]["location"]: d for d in cert_drafts}
            yield from cert_drafts
            yield from config_drafts
            for namespace, items in issuers:
                yield from issuer_drafts(context, namespace, items, certs_by_location)
            yield from jwks_drafts(
                context, _json(kubectl(target, ["get", "--raw", "/openid/v1/jwks"]))
            )

            for image, locations in sorted(images.items()):
                if not _IMAGE_REFERENCE.fullmatch(image):
                    log.warning("image reference %r is not examined: unexpected format", image)
                    continue
                try:
                    sbom = run_syft(image)
                except CollectorError as exc:
                    log.warning("image %s was not examined: %s", image, exc)
                    continue
                yield from library_drafts(image, sbom, locations)


register(K8sCollector())
