import json
import re
from pathlib import Path

import pytest

from pqc.agents import SKILLS_DIR, skill_instructions

SKILLS = ["pqc-enrich", "pqc-report", "pqc-triage"]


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
    assert "data" in body.lower() and "never" in body.lower() or name == "pqc-report"
