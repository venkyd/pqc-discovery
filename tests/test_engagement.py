from pathlib import Path

import pytest
import yaml

from pqc.engagement import EngagementError, ScopeError, load_engagement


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
