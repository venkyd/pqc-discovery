import subprocess
import sys
import zipfile
from pathlib import Path

import pytest
import yaml

from pqc import resources
from pqc.policy import PolicyError, load_policy


def test_stock_data_is_found_whatever_the_current_folder_is(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert (resources.data_dir("policy") / "nist.yaml").is_file()
    assert (resources.data_dir("rules") / "python.yaml").is_file()
    assert load_policy("nist").profile == "nist"


def test_data_shipped_inside_the_package_is_preferred(tmp_path, monkeypatch):
    packaged = tmp_path / "pqc"
    (packaged / "_data" / "policy").mkdir(parents=True)
    monkeypatch.setattr(resources, "_PACKAGE", packaged)
    assert resources.data_dir("policy") == packaged / "_data" / "policy"
    assert resources.data_dir("rules") == tmp_path / "rules"  # not packaged: the checkout


def test_a_profile_beside_the_engagement_is_found_before_the_stock_one(tmp_path):
    stock = yaml.safe_load((resources.data_dir("policy") / "nist.yaml").read_text())
    stock["references"], stock["profile"] = ["the client's own standard"], "house"
    (tmp_path / "policy").mkdir()
    (tmp_path / "policy" / "house.yaml").write_text(yaml.safe_dump(stock))
    assert load_policy("house", beside=tmp_path).references == ["the client's own standard"]
    assert load_policy("nist", beside=tmp_path).references != stock["references"]


def test_a_missing_profile_says_where_it_looked(tmp_path):
    with pytest.raises(PolicyError) as error:
        load_policy("house-rules", beside=tmp_path)
    assert str(tmp_path / "policy") in str(error.value)
    assert str(resources.data_dir("policy")) in str(error.value)


@pytest.mark.parametrize("profile", ["../nist", "a/b", "", ".."])
def test_a_profile_name_cannot_walk_out_of_the_policy_folder(profile):
    with pytest.raises(PolicyError, match="profile"):
        load_policy(profile)


def test_the_wheel_carries_the_policy_and_the_rules(tmp_path):
    built = subprocess.run(
        # The running interpreter, so a version file in a parent folder cannot interfere.
        ["uv", "build", "--wheel", "--python", sys.executable, "--out-dir", str(tmp_path)],
        capture_output=True,
        text=True,
        cwd=Path(__file__).resolve().parents[1],
    )
    assert built.returncode == 0, built.stderr
    (wheel,) = tmp_path.glob("*.whl")
    names = set(zipfile.ZipFile(wheel).namelist())
    assert "pqc/_data/policy/nist.yaml" in names
    assert {
        "pqc/_data/rules/python.yaml",
        "pqc/_data/rules/javascript.yaml",
        "pqc/_data/rules/go.yaml",
        "pqc/_data/skills/pqc-triage/SKILL.md",  # the model steps need them
    } <= names


def test_semgrep_installed_beside_the_interpreter_is_found_without_a_path(monkeypatch):
    from pqc.collectors import code

    monkeypatch.setenv("PATH", "")
    assert Path(code.semgrep_binary()).name == "semgrep"


def test_skills_are_found_through_the_same_lookup(tmp_path, monkeypatch):
    from pqc import agents

    assert (agents.SKILLS_DIR / "pqc-triage" / "SKILL.md").is_file()
    packaged = tmp_path / "pqc"
    (packaged / "_data" / "skills").mkdir(parents=True)
    monkeypatch.setattr(resources, "_PACKAGE", packaged)
    assert resources.data_dir("skills", checkout="skills/skills") == packaged / "_data" / "skills"
