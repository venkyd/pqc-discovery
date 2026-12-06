import base64
import json
from pathlib import Path

import pytest

from pqc.collectors import k8s
from pqc.collectors.base import CollectorError
from pqc.engagement import Engagement, ScopeError
from tests.helpers import make_cert_pem

CTX = "pqc-lab"
FAKE_KEY = (
    "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n"
)


def b64(text):
    return base64.b64encode(text.encode()).decode()


def secret_line(name, *pems):
    return f"{name}\t{b64(''.join(pems))}\n"


# ---- secrets


def test_tls_secret_certificates_become_findings():
    text = secret_line("shop-tls", make_cert_pem(cn="shop.lab"), make_cert_pem("ec", cn="lab-ca"))
    drafts = k8s.secret_drafts(CTX, "shop", text)
    assert [d["asset"]["location"] for d in drafts] == [
        "k8s/pqc-lab/ns/shop/secret/shop-tls/cert/0",
        "k8s/pqc-lab/ns/shop/secret/shop-tls/cert/1",
    ]
    assert drafts[0]["asset"]["environment"] == "kubernetes"
    assert (drafts[0]["crypto"]["algorithm"], drafts[0]["crypto"]["key_size"]) == ("RSA", 2048)
    assert drafts[1]["crypto"]["algorithm"] == "ECDSA"
    assert "secret shop/shop-tls" in drafts[0]["evidence"]


def test_key_material_in_secret_data_never_reaches_a_draft():
    text = secret_line("shop-tls", FAKE_KEY, make_cert_pem())
    drafts = k8s.secret_drafts(CTX, "shop", text)
    assert len(drafts) == 1
    assert "PRIVATE KEY" not in repr(drafts)
    assert "MIIEvQ" not in repr(drafts)


def test_bad_or_empty_secret_data_is_skipped_with_a_warning(caplog):
    text = "empty\t\nbroken\t!!!not-base64!!!\n" + secret_line("ok", make_cert_pem())
    with caplog.at_level("WARNING", logger="pqc.collector"):
        drafts = k8s.secret_drafts(CTX, "shop", text)
    assert [d["asset"]["location"] for d in drafts] == ["k8s/pqc-lab/ns/shop/secret/ok/cert/0"]
    assert "broken" in caplog.text


def test_ingress_adds_a_protects_relation_to_its_secret():
    drafts = k8s.secret_drafts(
        CTX,
        "shop",
        secret_line("shop-tls", make_cert_pem()) + secret_line("other", make_cert_pem()),
    )
    ingresses = {
        "items": [
            {"metadata": {"name": "shop"}, "spec": {"tls": [{"secretName": "shop-tls"}]}},
            {"metadata": {"name": "plain"}, "spec": {}},
        ]
    }
    k8s.link_ingresses(drafts, CTX, "shop", ingresses)
    by_loc = {d["asset"]["location"]: d for d in drafts}
    assert by_loc["k8s/pqc-lab/ns/shop/secret/shop-tls/cert/0"]["relations"] == [
        {"type": "protects", "target": "k8s/pqc-lab/ns/shop/ingress/shop"}
    ]
    assert "relations" not in by_loc["k8s/pqc-lab/ns/shop/secret/other/cert/0"]
    assert all("enrichment" not in d for d in drafts)


# ---- cert-manager


def certificate(name="shop-tls", private_key=None, issuer_kind="ClusterIssuer"):
    spec = {"secretName": name, "issuerRef": {"name": "lab-ca", "kind": issuer_kind}}
    if private_key is not None:
        spec["privateKey"] = private_key
    return {"metadata": {"name": name}, "spec": spec}


def test_certificate_config_with_explicit_key():
    (draft,) = k8s.certificate_config_drafts(
        CTX, "shop", {"items": [certificate(private_key={"algorithm": "RSA", "size": 2048})]}
    )
    assert draft["asset"] == {
        "type": "certificate_config",
        "name": "shop/shop-tls",
        "environment": "kubernetes",
        "location": "k8s/pqc-lab/ns/shop/certificate/shop-tls",
    }
    assert draft["crypto"] == {"function": "signature", "algorithm": "RSA", "key_size": 2048}
    assert draft["confidence"] == "high"
    assert draft["relations"] == [
        {"type": "depends_on", "target": "k8s/pqc-lab/clusterissuer/lab-ca"},
    ]


@pytest.mark.parametrize(
    "private_key,algorithm,key_size,confidence",
    [
        (None, "RSA", 2048, "medium"),
        ({}, "RSA", 2048, "medium"),
        ({"algorithm": "ECDSA"}, "ECDSA", 256, "high"),
        ({"algorithm": "ECDSA", "size": 384}, "ECDSA", 384, "high"),
        ({"algorithm": "Ed25519"}, "Ed25519", None, "high"),
        ({"algorithm": "RSA", "size": 4096}, "RSA", 4096, "high"),
    ],
)
def test_certificate_config_defaults(private_key, algorithm, key_size, confidence):
    (draft,) = k8s.certificate_config_drafts(
        CTX, "shop", {"items": [certificate(private_key=private_key)]}
    )
    assert (draft["crypto"]["algorithm"], draft["crypto"]["key_size"]) == (algorithm, key_size)
    assert draft["confidence"] == confidence
    if confidence == "medium":
        assert "default" in draft["evidence"]


def test_certificate_config_with_namespaced_issuer():
    (draft,) = k8s.certificate_config_drafts(
        CTX, "shop", {"items": [certificate(issuer_kind="Issuer")]}
    )
    assert draft["relations"][0]["target"] == "k8s/pqc-lab/ns/shop/issuer/lab-ca"


def ca_cert_draft(namespace="cert-manager"):
    (draft,) = k8s.secret_drafts(
        CTX, namespace, secret_line("lab-ca-keypair", make_cert_pem(cn="lab-ca"))
    )
    return {draft["asset"]["location"]: draft}


def test_cluster_issuer_backed_by_a_ca_secret_takes_the_ca_algorithm():
    issuers = {
        "items": [
            {"metadata": {"name": "lab-ca"}, "spec": {"ca": {"secretName": "lab-ca-keypair"}}}
        ]
    }
    (draft,) = k8s.issuer_drafts(CTX, None, issuers, ca_cert_draft())
    assert draft["asset"]["type"] == "issuer"
    assert draft["asset"]["location"] == "k8s/pqc-lab/clusterissuer/lab-ca"
    assert draft["crypto"] == {"function": "signature", "algorithm": "RSA", "key_size": 2048}
    assert draft["confidence"] == "high"
    assert draft["relations"] == [
        {"type": "uses", "target": "k8s/pqc-lab/ns/cert-manager/secret/lab-ca-keypair/cert/0"}
    ]


def test_namespaced_issuer_looks_for_its_secret_in_its_own_namespace():
    issuers = {
        "items": [
            {"metadata": {"name": "team-ca"}, "spec": {"ca": {"secretName": "lab-ca-keypair"}}}
        ]
    }
    (draft,) = k8s.issuer_drafts(CTX, "shop", issuers, ca_cert_draft("shop"))
    assert draft["asset"]["location"] == "k8s/pqc-lab/ns/shop/issuer/team-ca"
    assert draft["crypto"]["algorithm"] == "RSA"


@pytest.mark.parametrize(
    "spec,kind",
    [
        ({"acme": {"server": "https://acme.example"}}, "acme"),
        ({"selfSigned": {}}, "selfSigned"),
        ({"vault": {}}, "vault"),
        ({"ca": {"secretName": "not-in-scope"}}, "ca"),
        ({}, "unknown"),
    ],
)
def test_issuer_whose_signing_key_is_not_visible_is_unknown(spec, kind):
    issuers = {"items": [{"metadata": {"name": "x"}, "spec": spec}]}
    (draft,) = k8s.issuer_drafts(CTX, None, issuers, {})
    assert draft["crypto"] == {"function": "signature", "algorithm": "unknown"}
    assert draft["confidence"] == "low"
    assert kind in draft["evidence"]
    assert "relations" not in draft


# ---- signing key


def b64url(number, length):
    return base64.urlsafe_b64encode(number.to_bytes(length, "big")).rstrip(b"=").decode()


def test_jwks_keys():
    jwks = {
        "keys": [
            {
                "kty": "RSA",
                "alg": "RS256",
                "kid": "a",
                "n": b64url((1 << 2047) + 12345, 256),
                "e": "AQAB",
            },
            {"kty": "EC", "alg": "ES384", "kid": "b", "crv": "P-384", "x": "eA", "y": "eQ"},
            {"kty": "OKP", "kid": "c", "crv": "Ed25519", "x": "eA"},
        ]
    }
    drafts = k8s.jwks_drafts(CTX, jwks)
    assert [d["asset"]["location"] for d in drafts] == [
        "k8s/pqc-lab/service-account-issuer/key/0",
        "k8s/pqc-lab/service-account-issuer/key/1",
        "k8s/pqc-lab/service-account-issuer/key/2",
    ]
    assert [(d["crypto"]["algorithm"], d["crypto"]["key_size"]) for d in drafts] == [
        ("RSA", 2048),
        ("ECDSA", 384),
        ("Ed25519", None),
    ]
    assert all(
        d["asset"]["type"] == "key" and d["crypto"]["function"] == "signature" for d in drafts
    )
    assert jwks["keys"][0]["n"] not in repr(drafts)


def test_jwks_with_no_keys_or_malformed_key():
    assert k8s.jwks_drafts(CTX, {}) == []
    (draft,) = k8s.jwks_drafts(CTX, {"keys": [{"kty": "RSA", "n": "***"}]})
    assert draft["crypto"]["algorithm"] == "RSA"
    assert draft["crypto"]["key_size"] is None
    assert draft["confidence"] == "low"


# ---- images


def test_pod_images():
    pods = {
        "items": [
            {
                "metadata": {"name": "legacy-app"},
                "spec": {
                    "containers": [{"image": "alpine:3.14"}],
                    "initContainers": [{"image": "busybox:1.36"}],
                },
            },
            {"metadata": {"name": "other"}, "spec": {"containers": [{"image": "alpine:3.14"}]}},
        ]
    }
    assert k8s.pod_images(CTX, "shop", pods) == {
        "alpine:3.14": ["k8s/pqc-lab/ns/shop/pod/legacy-app", "k8s/pqc-lab/ns/shop/pod/other"],
        "busybox:1.36": ["k8s/pqc-lab/ns/shop/pod/legacy-app"],
    }


SBOM = {
    "artifacts": [
        {"name": "libcrypto1.1", "version": "1.1.1t-r2", "type": "apk"},
        {"name": "libssl1.1", "version": "1.1.1t-r2", "type": "apk"},
        {"name": "musl", "version": "1.2.2-r4", "type": "apk"},
        {"name": "ssl_client", "version": "1.33.1-r8", "type": "apk"},
        {"name": "openssl", "version": "3.5.1-r0", "type": "apk"},
    ]
}


def test_library_drafts_for_known_crypto_packages_only():
    drafts = k8s.library_drafts("alpine:3.14", SBOM, ["k8s/pqc-lab/ns/shop/pod/legacy-app"])
    assert [d["asset"]["location"] for d in drafts] == [
        "image/alpine:3.14/library/libcrypto1.1",
        "image/alpine:3.14/library/libssl1.1",
        "image/alpine:3.14/library/openssl",
    ]
    first = drafts[0]
    assert first["asset"]["type"] == "library"
    assert first["asset"]["name"] == "libcrypto1.1 1.1.1t-r2"
    assert first["crypto"] == {"function": "library", "algorithm": "OpenSSL"}
    assert first["library"] == {
        "name": "OpenSSL",
        "version": "1.1.1t-r2",
        "package": "libcrypto1.1",
    }
    assert first["relations"] == [
        {"type": "runs_in", "target": "k8s/pqc-lab/ns/shop/pod/legacy-app"}
    ]
    assert "alpine:3.14" in first["evidence"]


def test_library_drafts_with_empty_or_odd_sbom():
    assert k8s.library_drafts("x", {}, []) == []
    assert k8s.library_drafts("x", {"artifacts": [{"name": "openssl"}]}, []) == []


# ---- kubectl wrapper

TARGET = {"kubeconfig": "", "context": CTX, "namespaces": ["shop"]}


@pytest.fixture
def target(tmp_path):
    config = tmp_path / "readonly.kubeconfig"
    config.write_text("apiVersion: v1\n")
    return {**TARGET, "kubeconfig": str(config)}


def test_kubectl_always_names_the_kubeconfig_and_context(target, monkeypatch):
    seen = {}

    class Done:
        returncode = 0
        stdout = "ok"
        stderr = ""

    def fake_run(argv, **kwargs):
        seen["argv"] = argv
        seen["env"] = kwargs.get("env")
        return Done()

    monkeypatch.setattr(k8s.shutil, "which", lambda name: "/usr/bin/kubectl")
    monkeypatch.setattr(k8s.subprocess, "run", fake_run)
    assert k8s.kubectl(target, ["get", "pods", "-o", "json"], "shop") == "ok"
    argv = seen["argv"]
    assert argv[0] == "/usr/bin/kubectl"
    assert f"--kubeconfig={Path(target['kubeconfig']).resolve()}" in argv
    assert "--context=pqc-lab" in argv
    assert "--namespace=shop" in argv
    assert argv[-4:] == ["get", "pods", "-o", "json"]
    assert argv.index("--context=pqc-lab") < argv.index("get")


def test_kubectl_only_reads(target, monkeypatch):
    monkeypatch.setattr(k8s.shutil, "which", lambda name: "/usr/bin/kubectl")
    for verb in ["delete", "apply", "create", "patch", "exec", "edit"]:
        with pytest.raises(CollectorError, match="read"):
            k8s.kubectl(target, [verb, "pod", "x"])


def test_missing_kubeconfig_is_a_readable_error(monkeypatch):
    monkeypatch.setattr(k8s.shutil, "which", lambda name: "/usr/bin/kubectl")
    with pytest.raises(CollectorError, match="not found"):
        k8s.kubectl({**TARGET, "kubeconfig": "/nowhere/readonly.kubeconfig"}, ["get", "pods"])


def test_missing_kubectl_is_a_readable_error(target, monkeypatch):
    monkeypatch.setattr(k8s.shutil, "which", lambda name: None)
    with pytest.raises(CollectorError, match="kubectl"):
        k8s.kubectl(target, ["get", "pods"])


def test_kubectl_failure_carries_the_reason(target, monkeypatch):
    class Done:
        returncode = 1
        stdout = ""
        stderr = "error: You must be logged in to the server (Unauthorized)\n"

    monkeypatch.setattr(k8s.shutil, "which", lambda name: "/usr/bin/kubectl")
    monkeypatch.setattr(k8s.subprocess, "run", lambda *a, **k: Done())
    with pytest.raises(k8s.KubectlError, match="Unauthorized"):
        k8s.kubectl(target, ["get", "pods"])


def test_kubectl_timeout_is_a_readable_error(target, monkeypatch):
    def boom(*a, **k):
        raise k8s.subprocess.TimeoutExpired(cmd="kubectl", timeout=1)

    monkeypatch.setattr(k8s.shutil, "which", lambda name: "/usr/bin/kubectl")
    monkeypatch.setattr(k8s.subprocess, "run", boom)
    with pytest.raises(CollectorError, match="timed out"):
        k8s.kubectl(target, ["get", "pods"])


# ---- the collector end to end, with kubectl and syft replaced


def engagement(target):
    return Engagement.model_validate(
        {
            "name": "lab",
            "tier": "small",
            "policy_profile": "nist",
            "model_mode": "off",
            "scope": {"kubernetes": [target]},
            "collectors": ["k8s"],
        }
    )


class FakeCluster:
    """Answers the kubectl calls the collector makes."""

    def __init__(self, cert_manager=True):
        self.cert_manager = cert_manager
        self.calls = []
        self.leaf = make_cert_pem(cn="shop.lab")
        self.ca = make_cert_pem(cn="lab-ca")

    def __call__(self, target, args, namespace=None):
        self.calls.append((namespace, args))
        resource = args[1]
        if args[:2] == ["get", "--raw"]:
            return json.dumps(
                {"keys": [{"kty": "RSA", "alg": "RS256", "n": b64url(1 << 2047, 256), "e": "AQAB"}]}
            )
        if resource == "secrets":
            return {
                "shop": secret_line("shop-tls", self.leaf),
                "cert-manager": secret_line("lab-ca-keypair", self.ca),
            }[namespace]
        if resource.endswith("cert-manager.io") and not self.cert_manager:
            raise k8s.KubectlError(
                f'error: the server doesn\'t have a resource type "{resource.split(".")[0]}"'
            )
        if resource == "certificates.cert-manager.io":
            items = (
                [certificate(private_key={"algorithm": "RSA", "size": 2048})]
                if namespace == "shop"
                else []
            )
            return json.dumps({"items": items})
        if resource == "issuers.cert-manager.io":
            return json.dumps({"items": []})
        if resource == "clusterissuers.cert-manager.io":
            return json.dumps(
                {
                    "items": [
                        {
                            "metadata": {"name": "lab-ca"},
                            "spec": {"ca": {"secretName": "lab-ca-keypair"}},
                        }
                    ]
                }
            )
        if resource == "ingresses.networking.k8s.io":
            items = (
                [{"metadata": {"name": "shop"}, "spec": {"tls": [{"secretName": "shop-tls"}]}}]
                if namespace == "shop"
                else []
            )
            return json.dumps({"items": items})
        if resource == "pods":
            items = (
                [
                    {
                        "metadata": {"name": "legacy-app"},
                        "spec": {"containers": [{"image": "alpine:3.14"}]},
                    }
                ]
                if namespace == "shop"
                else []
            )
            return json.dumps({"items": items})
        raise AssertionError(f"unexpected kubectl call {args}")


def collect(monkeypatch, target, cluster, syft=lambda image: SBOM):
    monkeypatch.setattr(k8s, "kubectl", cluster)
    monkeypatch.setattr(k8s, "run_syft", syft)
    scoped = {**target, "namespaces": ["shop", "cert-manager"]}
    return list(k8s.K8sCollector().collect([scoped], engagement(scoped)))


def test_collector_reports_every_kind_of_finding(monkeypatch, target):
    cluster = FakeCluster()
    drafts = collect(monkeypatch, target, cluster)
    assert sorted(d["asset"]["location"] for d in drafts) == sorted(
        [
            "k8s/pqc-lab/ns/shop/secret/shop-tls/cert/0",
            "k8s/pqc-lab/ns/cert-manager/secret/lab-ca-keypair/cert/0",
            "k8s/pqc-lab/ns/shop/certificate/shop-tls",
            "k8s/pqc-lab/clusterissuer/lab-ca",
            "k8s/pqc-lab/service-account-issuer/key/0",
            "image/alpine:3.14/library/libcrypto1.1",
            "image/alpine:3.14/library/libssl1.1",
            "image/alpine:3.14/library/openssl",
        ]
    )
    by_loc = {d["asset"]["location"]: d for d in drafts}
    assert by_loc["k8s/pqc-lab/clusterissuer/lab-ca"]["crypto"]["algorithm"] == "RSA"
    assert by_loc["k8s/pqc-lab/ns/shop/secret/shop-tls/cert/0"]["relations"] == [
        {"type": "protects", "target": "k8s/pqc-lab/ns/shop/ingress/shop"},
        {"type": "depends_on", "target": "k8s/pqc-lab/ns/shop/certificate/shop-tls"},
    ]


def test_collector_only_looks_in_scoped_namespaces(monkeypatch, target):
    cluster = FakeCluster()
    collect(monkeypatch, target, cluster)
    assert {ns for ns, _ in cluster.calls} == {"shop", "cert-manager", None}
    cluster_wide = [args for ns, args in cluster.calls if ns is None]
    assert all(
        args[:2] == ["get", "--raw"] or args[1] == "clusterissuers.cert-manager.io"
        for args in cluster_wide
    )
    assert not any("-A" in args or "--all-namespaces" in args for _, args in cluster.calls)


def test_secret_query_asks_for_the_certificate_field_only(monkeypatch, target):
    cluster = FakeCluster()
    collect(monkeypatch, target, cluster)
    secret_calls = [args for _, args in cluster.calls if args[1] == "secrets"]
    assert secret_calls
    for args in secret_calls:
        joined = " ".join(args)
        assert "tls\\.crt" in joined
        assert "tls.key" not in joined and "tls\\.key" not in joined
        assert any(arg.startswith("jsonpath=") for arg in args)
        assert "json" not in args and "yaml" not in args


def test_cluster_without_cert_manager_still_reports_the_rest(monkeypatch, target):
    drafts = collect(monkeypatch, target, FakeCluster(cert_manager=False))
    locations = {d["asset"]["location"] for d in drafts}
    assert "k8s/pqc-lab/ns/shop/secret/shop-tls/cert/0" in locations
    assert "k8s/pqc-lab/service-account-issuer/key/0" in locations
    assert "image/alpine:3.14/library/libcrypto1.1" in locations
    assert not any(
        "certificate/" in loc or "issuer/" in loc
        for loc in locations
        if "service-account" not in loc
    )


def test_image_that_cannot_be_examined_is_a_note_not_a_failure(monkeypatch, target, caplog):
    def no_syft(image):
        raise CollectorError("neither syft nor docker found")

    with caplog.at_level("WARNING", logger="pqc.collector"):
        drafts = collect(monkeypatch, target, FakeCluster(), syft=no_syft)
    assert "alpine:3.14" in caplog.text
    assert len(drafts) == 5
    assert not any(d["asset"]["type"] == "library" for d in drafts)


def test_odd_image_reference_is_never_passed_to_syft(monkeypatch, target, caplog):
    cluster = FakeCluster()
    original = cluster.__call__

    def with_odd_image(tgt, args, namespace=None):
        if args[1] == "pods" and namespace == "shop":
            return json.dumps(
                {
                    "items": [
                        {
                            "metadata": {"name": "p"},
                            "spec": {"containers": [{"image": "--output=/etc/x"}]},
                        }
                    ]
                }
            )
        return original(tgt, args, namespace)

    seen = []
    with caplog.at_level("WARNING", logger="pqc.collector"):
        collect(monkeypatch, target, with_odd_image, syft=lambda image: seen.append(image) or SBOM)
    assert seen == []
    assert "--output=/etc/x" in caplog.text


def test_auth_failure_fails_the_surface(monkeypatch, target):
    def unauthorized(tgt, args, namespace=None):
        raise k8s.KubectlError("error: You must be logged in to the server (Unauthorized)")

    with pytest.raises(CollectorError, match="Unauthorized"):
        collect(monkeypatch, target, unauthorized)


def test_out_of_scope_cluster_is_refused(monkeypatch, target):
    cluster = FakeCluster()
    monkeypatch.setattr(k8s, "kubectl", cluster)
    other = {**target, "context": "minikube"}
    with pytest.raises(ScopeError):
        list(k8s.K8sCollector().collect([other], engagement(target)))
    assert cluster.calls == []


def test_run_syft_prefers_the_binary_and_falls_back_to_docker(monkeypatch):
    calls = []

    class Done:
        returncode = 0
        stdout = "{}"
        stderr = ""

    monkeypatch.setattr(k8s.subprocess, "run", lambda argv, **k: calls.append(argv) or Done())
    monkeypatch.setattr(k8s.shutil, "which", lambda name: f"/bin/{name}")
    k8s.run_syft("alpine:3.14")
    monkeypatch.setattr(
        k8s.shutil, "which", lambda name: "/bin/docker" if name == "docker" else None
    )
    k8s.run_syft("alpine:3.14")
    assert calls[0][:2] == ["/bin/syft", "registry:alpine:3.14"]
    assert calls[1][:5] == ["/bin/docker", "run", "--rm", k8s.SYFT_IMAGE, "registry:alpine:3.14"]
    assert "alpine:3.14" not in calls[0] and "alpine:3.14" not in calls[1]
    monkeypatch.setattr(k8s.shutil, "which", lambda name: None)
    with pytest.raises(CollectorError, match="syft"):
        k8s.run_syft("alpine:3.14")


@pytest.mark.lab
def test_lab_cluster():
    target = {
        "kubeconfig": "lab/k8s/out/readonly.kubeconfig",
        "context": "pqc-lab",
        "namespaces": ["shop", "cert-manager"],
    }
    drafts = list(k8s.K8sCollector().collect([target], engagement(target)))
    found = {
        d["asset"]["location"]: (d["crypto"]["algorithm"], d["crypto"].get("key_size"))
        for d in drafts
    }
    assert found == {
        "k8s/pqc-lab/ns/shop/secret/shop-tls/cert/0": ("RSA", 2048),
        "k8s/pqc-lab/ns/cert-manager/secret/lab-ca-keypair/cert/0": ("RSA", 2048),
        "k8s/pqc-lab/ns/shop/certificate/shop-tls": ("RSA", 2048),
        "k8s/pqc-lab/clusterissuer/lab-ca": ("RSA", 2048),
        "k8s/pqc-lab/service-account-issuer/key/0": ("RSA", 2048),
        "image/alpine:3.14/library/libcrypto1.1": ("OpenSSL", None),
        "image/alpine:3.14/library/libssl1.1": ("OpenSSL", None),
    }
    assert "PRIVATE KEY" not in repr(drafts)


# ---- review fixes


def test_an_issued_certificate_depends_on_its_certificate_object():
    drafts = k8s.secret_drafts(
        CTX,
        "shop",
        secret_line("shop-tls", make_cert_pem()) + secret_line("other", make_cert_pem()),
    )
    k8s.link_certificates(
        drafts, CTX, "shop", {"items": [certificate(), {"metadata": {"name": "bare"}, "spec": {}}]}
    )
    by_loc = {d["asset"]["location"]: d for d in drafts}
    assert by_loc["k8s/pqc-lab/ns/shop/secret/shop-tls/cert/0"]["relations"] == [
        {"type": "depends_on", "target": "k8s/pqc-lab/ns/shop/certificate/shop-tls"}
    ]
    assert "relations" not in by_loc["k8s/pqc-lab/ns/shop/secret/other/cert/0"]


def failing(cluster, should_fail, message):
    def answer(tgt, args, namespace=None):
        if should_fail(args, namespace):
            raise k8s.KubectlError(message)
        return cluster(tgt, args, namespace)

    return answer


def test_a_forbidden_signing_key_endpoint_keeps_everything_else(monkeypatch, target, caplog):
    cluster = failing(
        FakeCluster(),
        lambda args, ns: args[:2] == ["get", "--raw"],
        'Error from server (Forbidden): cannot get path "/openid/v1/jwks"',
    )
    with caplog.at_level("WARNING", logger="pqc.collector"):
        drafts = collect(monkeypatch, target, cluster)
    locations = {d["asset"]["location"] for d in drafts}
    assert "k8s/pqc-lab/ns/shop/secret/shop-tls/cert/0" in locations
    assert "k8s/pqc-lab/clusterissuer/lab-ca" in locations
    assert "image/alpine:3.14/library/libcrypto1.1" in locations
    assert not any("service-account-issuer" in loc for loc in locations)
    assert "signing key" in caplog.text and "Forbidden" in caplog.text


def test_one_forbidden_namespace_keeps_the_others(monkeypatch, target, caplog):
    cluster = failing(
        FakeCluster(),
        lambda args, ns: ns == "cert-manager",
        "Error from server (Forbidden): secrets is forbidden in the namespace cert-manager",
    )
    with caplog.at_level("WARNING", logger="pqc.collector"):
        drafts = collect(monkeypatch, target, cluster)
    locations = {d["asset"]["location"] for d in drafts}
    assert "k8s/pqc-lab/ns/shop/secret/shop-tls/cert/0" in locations
    assert "k8s/pqc-lab/service-account-issuer/key/0" in locations
    assert not any("/ns/cert-manager/" in loc for loc in locations)
    assert "cert-manager" in caplog.text and "Forbidden" in caplog.text


def test_cert_manager_objects_that_are_forbidden_are_noted_not_fatal(monkeypatch, target, caplog):
    cluster = failing(
        FakeCluster(),
        lambda args, ns: args[1].endswith("cert-manager.io"),
        "Error from server (Forbidden): certificates.cert-manager.io is forbidden",
    )
    with caplog.at_level("WARNING", logger="pqc.collector"):
        drafts = collect(monkeypatch, target, cluster)
    assert "k8s/pqc-lab/ns/shop/secret/shop-tls/cert/0" in {d["asset"]["location"] for d in drafts}
    assert "Forbidden" in caplog.text


def test_a_non_object_sbom_is_a_note_for_that_image(monkeypatch, target, caplog):
    with caplog.at_level("WARNING", logger="pqc.collector"):
        drafts = collect(
            monkeypatch, target, FakeCluster(), syft=lambda image: ["not", "an", "object"]
        )
    assert len(drafts) == 5
    assert "alpine:3.14" in caplog.text
