import pytest
import yaml
from pydantic import ValidationError

from pqc.engagement import Engagement, EngagementError, ScopeError, load_engagement


def write(tmp_path, **overrides):
    repo = tmp_path / "repo"
    repo.mkdir(exist_ok=True)
    data = {
        "name": "lab",
        "tier": "small",
        "policy_profile": "nist",
        "model_mode": "off",
        "scope": {"repos": [str(repo)], "tls": ["localhost:8443"]},
        "collectors": ["code", "tls"],
    }
    data.update(overrides)
    path = tmp_path / "engagement.yaml"
    path.write_text(yaml.safe_dump(data))
    return path


def test_loads_valid_engagement(tmp_path):
    eng = load_engagement(write(tmp_path))
    assert eng.name == "lab"
    assert eng.targets("tls") == ["localhost:8443"]
    assert eng.targets("repos") == [str(tmp_path / "repo")]
    assert eng.targets("ldap") == []


def test_target_in_scope_passes(tmp_path):
    eng = load_engagement(write(tmp_path))
    eng.require_in_scope("tls", "localhost:8443")
    eng.require_in_scope("tls", "LOCALHOST:8443")
    eng.require_in_scope("repos", str(tmp_path / "repo"))


@pytest.mark.parametrize(
    "kind,target",
    [
        ("tls", "localhost:9999"),
        ("tls", "example.com:443"),
        ("repos", "/"),
        ("ldap", "localhost:1636"),
        ("nonsense", "x"),
    ],
)
def test_target_out_of_scope_is_refused(tmp_path, kind, target):
    eng = load_engagement(write(tmp_path))
    with pytest.raises(ScopeError):
        eng.require_in_scope(kind, target)


def test_repo_scope_does_not_cover_parent_or_sibling(tmp_path):
    eng = load_engagement(write(tmp_path))
    (tmp_path / "repo2").mkdir()
    with pytest.raises(ScopeError):
        eng.require_in_scope("repos", str(tmp_path))
    with pytest.raises(ScopeError):
        eng.require_in_scope("repos", str(tmp_path / "repo2"))


def test_path_in_scope(tmp_path):
    eng = load_engagement(write(tmp_path))
    inside = tmp_path / "repo" / "a.py"
    inside.write_text("")
    outside = tmp_path / "secret.py"
    outside.write_text("")
    link = tmp_path / "repo" / "link.py"
    link.symlink_to(outside)
    assert eng.path_in_scope(inside)
    assert not eng.path_in_scope(outside)
    assert not eng.path_in_scope(link)


@pytest.mark.parametrize(
    "overrides,message",
    [
        ({"tier": "huge"}, "tier"),
        ({"model_mode": "maybe"}, "model_mode"),
        ({"name": "Has Spaces"}, "name"),
        ({"collectors": []}, "collectors"),
        ({"extra_key": 1}, "extra_key"),
        ({"scope": {"tls": ["localhost"]}}, "host:port"),
        ({"scope": {"tls": ["localhost:notaport"]}}, "host:port"),
        ({"scope": {"repos": ["/definitely/not/here"]}}, "not a directory"),
        ({"scope": {"bucket": ["x"]}}, "bucket"),
        ({"scope": {"tls": ["-h:1"]}}, "host:port"),
        ({"scope": {"tls": ["a:99999"]}}, "host:port"),
        ({"scope": {"tls": ["a:0"]}}, "host:port"),
        ({"scope": {"tls": ["h:1\n"]}}, "host:port"),
        ({"scope": {"repos": [""]}}, "repos"),
    ],
)
def test_invalid_engagement_gives_readable_error(tmp_path, overrides, message):
    with pytest.raises(EngagementError, match=message):
        load_engagement(write(tmp_path, **overrides))


def test_bad_yaml_gives_readable_error(tmp_path):
    path = tmp_path / "engagement.yaml"
    path.write_text("name: [unclosed")
    with pytest.raises(EngagementError, match="engagement.yaml"):
        load_engagement(path)


def test_empty_file_gives_readable_error(tmp_path):
    path = tmp_path / "engagement.yaml"
    path.write_text("")
    with pytest.raises(EngagementError):
        load_engagement(path)


def test_missing_file_gives_readable_error(tmp_path):
    with pytest.raises(EngagementError, match="not found"):
        load_engagement(tmp_path / "absent.yaml")


def test_two_repos_with_the_same_directory_name_are_rejected(tmp_path):
    (tmp_path / "a" / "svc").mkdir(parents=True)
    (tmp_path / "b" / "svc").mkdir(parents=True)
    path = write(
        tmp_path, scope={"repos": [str(tmp_path / "a" / "svc"), str(tmp_path / "b" / "svc")]}
    )
    with pytest.raises(EngagementError, match="same directory name"):
        load_engagement(path)


K8S = {
    "kubeconfig": "lab/k8s/out/readonly.kubeconfig",
    "context": "pqc-lab",
    "namespaces": ["shop"],
}


def test_kubernetes_target_loads_and_is_returned_as_a_dict(tmp_path):
    eng = load_engagement(write(tmp_path, scope={"kubernetes": [K8S]}))
    assert eng.targets("kubernetes") == [K8S]
    eng.require_in_scope("kubernetes", dict(K8S))


@pytest.mark.parametrize(
    "change",
    [
        {"context": "minikube"},
        {"namespaces": ["shop", "kube-system"]},
        {"kubeconfig": "/home/me/.kube/config"},
    ],
)
def test_a_different_cluster_context_or_namespace_set_is_out_of_scope(tmp_path, change):
    eng = load_engagement(write(tmp_path, scope={"kubernetes": [K8S]}))
    with pytest.raises(ScopeError):
        eng.require_in_scope("kubernetes", {**K8S, **change})


@pytest.mark.parametrize(
    "entry,message",
    [
        ({"kubeconfig": "k", "context": "c"}, "namespaces"),
        ({"kubeconfig": "k", "context": "c", "namespaces": []}, "namespaces"),
        ({"context": "c", "namespaces": ["a"]}, "kubeconfig"),
        ({"kubeconfig": "k", "context": "", "namespaces": ["a"]}, "context"),
        (
            {"kubeconfig": "k", "context": "c", "namespaces": ["a"], "all_namespaces": True},
            "all_namespaces",
        ),
    ],
)
def test_invalid_kubernetes_target_is_rejected(tmp_path, entry, message):
    with pytest.raises(EngagementError, match=message):
        load_engagement(write(tmp_path, scope={"kubernetes": [entry]}))


def test_declared_exposure_uses_the_longest_matching_prefix(tmp_path):
    eng = load_engagement(
        write(
            tmp_path,
            exposure={
                "tls": "internal",
                "tls/localhost:8443": "internet",
            },
        )
    )
    assert eng.declared_exposure("tls/localhost:8443/key-exchange") == "internet"
    assert eng.declared_exposure("tls/localhost:8443") == "internet"
    assert eng.declared_exposure("tls/localhost:84430/key-exchange") == "internal"
    assert eng.declared_exposure("tls/other:1/cert/0") == "internal"
    assert eng.declared_exposure("ldap/localhost:1636/cert/0") is None


def test_exposure_defaults_to_empty_and_rejects_unknown_values(tmp_path):
    assert load_engagement(write(tmp_path)).exposure == {}
    with pytest.raises(EngagementError, match="exposure"):
        load_engagement(write(tmp_path, exposure={"tls/a:1": "public"}))


def test_repo_roots_maps_directory_names_to_resolved_paths(tmp_path):
    (tmp_path / "payments").mkdir()
    eng = load_engagement(write(tmp_path, scope={"repos": [str(tmp_path / "payments")]}))
    assert eng.repo_roots() == {"payments": (tmp_path / "payments").resolve()}
    assert load_engagement(write(tmp_path, scope={"tls": ["a:1"]})).repo_roots() == {}


def test_model_settings_have_defaults_and_are_validated(tmp_path):
    eng = load_engagement(write(tmp_path))
    assert (eng.model, eng.model_budget_usd) == ("claude-sonnet-5-5", 2.0)
    eng = load_engagement(write(tmp_path, model="claude-haiku-5-5", model_budget_usd=0.5))
    assert (eng.model, eng.model_budget_usd) == ("claude-haiku-5-5", 0.5)
    for bad in ({"model_budget_usd": 0}, {"model_budget_usd": -1}, {"model": ""}):
        with pytest.raises(EngagementError):
            load_engagement(write(tmp_path, **bad))


AWS = {"account": "123456789012", "region": "us-east-1"}


def aws_engagement(**target):
    return Engagement.model_validate(
        {
            "name": "lab",
            "tier": "small",
            "policy_profile": "nist",
            "model_mode": "off",
            "scope": {"aws": [{**AWS, **target}]},
            "collectors": ["aws"],
        }
    )


def test_an_aws_target_names_an_account_a_region_and_one_way_in():
    engagement = aws_engagement(profile="readonly")
    assert engagement.targets("aws") == [{**AWS, "profile": "readonly", "endpoint_url": None}]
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
    [
        {},  # neither a profile nor an endpoint
        {"profile": "readonly", "endpoint_url": "http://127.0.0.1:15000"},  # both
        {"endpoint_url": "http://example.com:5000"},  # not loopback
        {"endpoint_url": "https://kms.us-east-1.amazonaws.com"},
        {"endpoint_url": "http://127.0.0.1.example.com:5000"},
        {"endpoint_url": "http://user:pass@127.0.0.1:5000"},
        {"endpoint_url": "ftp://127.0.0.1:5000"},
        {"profile": "readonly", "account": "12345"},
        {"profile": "readonly", "region": "US East"},
        {"profile": "readonly", "secret_access_key": "x"},
    ],
)
def test_an_aws_target_that_is_not_safe_to_use_is_rejected(target):
    with pytest.raises(ValidationError):
        aws_engagement(**target)


@pytest.mark.parametrize(
    "url",
    [
        "http://local\nhost:15000",
        "http://127.0.0.1:15000\n",
        "http://127.0.0.1:15000\t",
        " http://127.0.0.1:15000",
        "http://127.0.0.1:15000 ",
        "http://127.0.0.1:\x0015000",
    ],
)
def test_an_emulator_endpoint_with_whitespace_or_control_characters_is_rejected(url):
    with pytest.raises(ValidationError):
        aws_engagement(endpoint_url=url)


def test_declared_facts_merge_by_prefix_and_the_longest_wins(tmp_path):
    eng = load_engagement(
        write(
            tmp_path,
            assets={
                "repo": {"owner": "platform", "changeability": "own"},
                "repo/payments": {
                    "owner": "@team-payments",
                    "data_class": "customer",
                    "shelf_life_years": 7,
                },
            },
        )
    )
    assert eng.declared_facts("repo/payments/keys.py#rsa-keygen-1") == {
        "owner": "@team-payments",
        "changeability": "own",
        "data_class": "customer",
        "shelf_life_years": 7,
    }
    assert eng.declared_facts("repo/auth/tokens.js#jwt-sign-alg-1") == {
        "owner": "platform",
        "changeability": "own",
    }
    assert eng.declared_facts("repo/paymentsx/a.py#x-1") == {
        "owner": "platform",
        "changeability": "own",
    }
    assert eng.declared_facts("tls/a:443/key-exchange") == {}


@pytest.mark.parametrize(
    "facts,message",
    [
        ({}, "at least one"),
        ({"owner": "a\nb"}, "one line"),
        ({"owner": ""}, "owner"),
        ({"owner": "x" * 101}, "owner"),
        ({"data_class": "secret"}, "data_class"),
        ({"shelf_life_years": -1}, "shelf_life_years"),
        ({"shelf_life_years": True}, "shelf_life_years"),
        ({"shelf_life_years": "seven"}, "shelf_life_years"),
        ({"changeability": "easy"}, "changeability"),
        ({"exposure": "internet"}, "exposure"),
    ],
)
def test_an_asset_declaration_that_is_not_well_formed_is_refused(tmp_path, facts, message):
    with pytest.raises(EngagementError, match=message):
        load_engagement(write(tmp_path, assets={"repo/payments": facts}))
