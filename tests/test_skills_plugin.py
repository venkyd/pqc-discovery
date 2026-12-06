import json
import re
from pathlib import Path

import pytest

from pqc.agents import SKILLS_DIR, skill_instructions

ENGINE_SKILLS = ["pqc-enrich", "pqc-report", "pqc-triage"]
CONSULTANT_SKILLS = ["pqc-add-collector", "pqc-engagement", "pqc-migration-plan"]
SKILLS = sorted(ENGINE_SKILLS + CONSULTANT_SKILLS)


def test_manifest_is_valid():
    manifest = json.loads(Path("skills/.claude-plugin/plugin.json").read_text())
    assert manifest["name"] == "pqc-discovery"
    assert manifest["description"]


def test_every_skill_directory_is_listed():
    assert sorted(p.name for p in SKILLS_DIR.iterdir() if p.is_dir()) == SKILLS


@pytest.mark.parametrize("name", SKILLS)
def test_skill_file_has_matching_front_matter_and_loads(name):
    text = (SKILLS_DIR / name / "SKILL.md").read_text()
    front = re.match(r"\A---\n(.*?)\n---\n", text, re.S).group(1)
    assert f"name: {name}" in front
    assert re.search(r"^description: Use when ", front, re.M)
    body = skill_instructions(name)
    assert body and not body.startswith("---")
    if name in ENGINE_SKILLS and name != "pqc-report":
        assert "data" in body.lower() and "never" in body.lower()
    assert len(body.split()) <= 500, f"{name} is {len(body.split())} words"


def test_the_manifest_describes_both_kinds_of_skill():
    manifest = json.loads(Path("skills/.claude-plugin/plugin.json").read_text())
    for word in ("triage", "engagement", "plan", "collector"):
        assert word in manifest["description"]
    assert manifest["version"] == "0.2.0"
