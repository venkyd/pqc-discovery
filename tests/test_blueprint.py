"""The blueprint's structure, and that what it names exists. It does not judge
the prose; it stops the documents drifting from the tool."""
import re
from pathlib import Path

import pytest

from pqc.cli import build_parser
from pqc.policy import load_policy

ROOT = Path("blueprint")
DOCS = ["README.md", "playbook.md", "tiers.md", "remediation-patterns.md",
        "adoption-guide.md", "engagement-kit.md", "discovery-guide.md",
        "leadership-brief.md", "vendor-neutrality.md", "risks-and-roadblocks.md"]
PHASES = ["Scope and authorise", "Discover", "Enrich and rank", "Plan", "Migrate",
          "Keep current"]
PATTERNS = ["tls-key-exchange", "certificate", "code-key-generation", "code-signing",
            "library-upgrade", "directory-trust", "vendor-controlled", "needs-triage"]
PARTS = ["**Applies to:**", "**Options:**", "**Interim step:**", "**Typical effort:**",
         "**Verify:**", "**In the lab:**"]


def read(name):
    return (ROOT / name).read_text()


def sections(text, level="## "):
    """Heading text to the body under it."""
    found, current = {}, None
    for line in text.splitlines():
        if line.startswith(level):
            current = line[len(level):].strip()
            found[current] = []
        elif current is not None:
            found[current].append(line)
    return {title: "\n".join(body) for title, body in found.items()}


@pytest.mark.parametrize("name", DOCS)
def test_each_document_exists_with_one_title(name):
    text = read(name)
    assert text.startswith("# ")
    assert len(re.findall(r"^# ", text, re.M)) == 1


def test_the_readme_links_every_document():
    text = read("README.md")
    for name in DOCS[1:]:
        assert f"]({name})" in text


def test_the_playbook_has_six_phases_each_with_entry_and_exit_criteria():
    found = sections(read("playbook.md"))
    titles = [t for t in found if re.match(r"\d\. ", t)]
    assert [t.split(". ", 1)[1] for t in titles] == PHASES
    for title in titles:
        body = found[title]
        assert "**Entry:**" in body and "**Exit:**" in body and "**Do:**" in body, title


def test_the_tiers_table_has_a_row_for_every_phase_and_three_sizes():
    text = read("tiers.md")
    rows = [line for line in text.splitlines() if line.startswith("|")]
    header = next(r for r in rows if "Small" in r)
    assert [c.strip() for c in header.strip("|").split("|")][1:] == ["Small", "Medium", "Large"]
    first_cells = [r.strip("|").split("|")[0].strip() for r in rows]
    for phase in PHASES:
        assert phase in first_cells, phase
    for topic in ("Collectors", "Engagement files", "Model mode", "Backlog owner",
                  "Governance", "Drift check"):
        assert topic in first_cells, topic


def test_every_remediation_pattern_has_every_part():
    found = sections(read("remediation-patterns.md"))
    slugs = [t.split(":")[0] for t in found if ":" in t]
    assert slugs == PATTERNS
    for title, body in found.items():
        if ":" in title:
            for part in PARTS:
                assert part in body, (title, part)


def test_every_risk_that_scores_maps_to_a_pattern():
    text = read("remediation-patterns.md")
    table = sections(text)["Which pattern for which finding"]
    scoring = load_policy("nist").scoring
    for risk, weight in scoring.risk_weight.items():
        if weight > 0:
            assert f"`{risk}`" in table, risk
    for slug in re.findall(r"`([a-z-]+)`", table):
        assert slug in PATTERNS or slug in scoring.risk_weight, slug


def commands():
    parser = build_parser()
    actions = next(a for a in parser._actions if a.dest == "command")
    return {name: {flag for action in sub._actions for flag in action.option_strings}
            for name, sub in actions.choices.items()}


@pytest.mark.parametrize("name", DOCS)
def test_every_pqc_command_and_flag_named_exists(name):
    known = commands()
    for match in re.finditer(r"\bpqc (\w+)((?: [^\n`|]*)?)", read(name)):
        command, rest = match.group(1), match.group(2)
        assert command in known, f"{name}: pqc {command}"
        for flag in re.findall(r"(--[a-z][a-z-]*)", rest):
            assert flag in known[command], f"{name}: pqc {command} {flag}"


@pytest.mark.parametrize("name", DOCS)
def test_every_repo_path_named_exists(name):
    for path in re.findall(r"`((?:pqc|policy|engagements|lab|skills|evals|rules|tests|blueprint|\.github)/[^`\s<>*]+)`", read(name)):
        assert Path(path).exists(), f"{name}: {path}"


@pytest.mark.parametrize("name", DOCS)
def test_no_placeholders_or_invented_clients(name):
    text = read(name)
    for word in ("TODO", "TBD", "lorem", "Acme"):
        assert word not in text


REQUIRED_SECTIONS = {
    "discovery-guide.md": ["What needs migrating", "Two directions",
                           "Surfaces and collectors", "Where cryptography lives",
                           "What every finding must carry", "Judging completeness",
                           "Common mistakes"],
    "leadership-brief.md": ["Why now", "Decisions only leadership can take",
                            "What to ask for each quarter", "What to expect",
                            "First ninety days"],
    "vendor-neutrality.md": ["Principles", "How this repo applies them",
                             "Where this repo is not neutral yet",
                             "Evaluating a vendor tool", "Questions for every supplier",
                             "Contract points", "Avoiding new lock-in"],
    "risks-and-roadblocks.md": ["Technical issues", "Organisational roadblocks",
                                "What the tool cannot tell you"],
    "adoption-guide.md": ["Fast start"],
}


@pytest.mark.parametrize("name,titles", REQUIRED_SECTIONS.items())
def test_required_sections_are_present(name, titles):
    found = sections(read(name))
    for title in titles:
        assert title in found, (name, title)


def test_the_playbook_states_a_migration_order():
    text = read("playbook.md")
    assert "### Migration order" in text
    order = text.split("### Migration order", 1)[1]
    for risk in ("`no_pqc_support`", "`hndl`", "`signature`"):
        assert risk in order, risk
    assert order.index("`no_pqc_support`") < order.index("`hndl`") < order.index("`signature`")


def test_every_technical_issue_says_whether_the_lab_shows_it():
    table = sections(read("risks-and-roadblocks.md"))["Technical issues"]
    rows = [r for r in table.splitlines() if r.startswith("|") and "---" not in r][1:]
    assert rows
    for row in rows:
        last = row.strip("|").split("|")[-1].strip()
        assert last.startswith(("Yes", "Not seeded")), row


def test_neutrality_names_its_own_dependencies():
    body = sections(read("vendor-neutrality.md"))["Where this repo is not neutral yet"]
    for name in ("Semgrep", "Syft", "model"):
        assert name in body, name
