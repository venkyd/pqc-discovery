"""The blueprint's structure, and that what it names exists. It does not judge
the prose; it stops the documents drifting from the tool."""

import re
from pathlib import Path

import pytest

from pqc.cli import build_parser
from pqc.policy import load_policy

ROOT = Path("blueprint")
DOCS = [
    "README.md",
    "playbook.md",
    "tiers.md",
    "remediation-patterns.md",
    "adoption-guide.md",
    "engagement-kit.md",
    "discovery-guide.md",
    "leadership-brief.md",
    "vendor-neutrality.md",
    "risks-and-roadblocks.md",
    "brief.md",
    "worked-example.md",
]
PHASES = ["Scope and authorise", "Discover", "Enrich and rank", "Plan", "Migrate", "Keep current"]
PATTERNS = [
    "tls-key-exchange",
    "certificate",
    "code-key-generation",
    "code-signing",
    "library-upgrade",
    "directory-trust",
    "vendor-controlled",
    "needs-triage",
]
PARTS = [
    "**Applies to:**",
    "**Options:**",
    "**Interim step:**",
    "**Typical effort:**",
    "**Verify:**",
    "**In the lab:**",
]


def read(name):
    return (ROOT / name).read_text()


def sections(text, level="## "):
    """Heading text to the body under it."""
    found, current = {}, None
    for line in text.splitlines():
        if line.startswith(level):
            current = line[len(level) :].strip()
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
    for topic in (
        "Collectors",
        "Engagement files",
        "Model mode",
        "Backlog owner",
        "Governance",
        "Drift check",
    ):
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
    return {
        name: {flag for action in sub._actions for flag in action.option_strings}
        for name, sub in actions.choices.items()
    }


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
    for path in re.findall(
        r"`((?:pqc|policy|engagements|lab|skills|evals|rules|tests|blueprint|schema|docs|\.github)/[^`\s<>*]+)`",
        read(name),
    ):
        assert Path(path).exists(), f"{name}: {path}"


@pytest.mark.parametrize("name", DOCS)
def test_no_placeholders_or_invented_clients(name):
    text = read(name)
    for word in ("TODO", "TBD", "lorem", "Acme"):
        assert word not in text


REQUIRED_SECTIONS = {
    "discovery-guide.md": [
        "What needs migrating",
        "Two directions",
        "Surfaces and collectors",
        "Where cryptography lives",
        "What every finding must carry",
        "Judging completeness",
        "Common mistakes",
    ],
    "leadership-brief.md": [
        "Why now",
        "Decisions only leadership can take",
        "What to ask for each quarter",
        "What to expect",
        "First ninety days",
    ],
    "vendor-neutrality.md": [
        "Principles",
        "How this repo applies them",
        "Where this repo is not neutral yet",
        "Evaluating a vendor tool",
        "Questions for every supplier",
        "Contract points",
        "Avoiding new lock-in",
    ],
    "risks-and-roadblocks.md": [
        "Technical issues",
        "Organisational roadblocks",
        "What the tool cannot tell you",
    ],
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


# Hyphenated names that are neither a pattern, a query nor a skill.
OTHER_NAMES = {"needs-review", "shop-tls"}


def unknown_names(text):
    """Flags, queries, patterns and skills named in backticks that do not exist."""
    from pqc import graph

    flags = {flag for known in commands().values() for flag in known}
    skills = {p.name for p in Path("skills/skills").iterdir() if p.is_dir()}
    names = set(PATTERNS) | set(graph.QUERIES) | skills | OTHER_NAMES
    unknown = []
    for span in re.findall(r"`([^`\n]+)`", text):
        unknown += [
            flag for flag in re.findall(r"(?<![\w-])--[a-z][a-z-]*", span) if flag not in flags
        ]
        if re.fullmatch(r"[a-z]+(?:-[a-z]+)+", span) and span not in names:
            unknown.append(span)
    return unknown


@pytest.mark.parametrize(
    "text",
    [
        "run it with `--no-llm`",
        "accept with `--purge`",
        "the `--without-model` flag of `pqc run`",
        "the `internet-nonexistent` query",
        "the `pqc-kickoff` skill",
        "`pqc run X --only code --fast`",
    ],
)
def test_the_name_check_rejects_what_does_not_exist(text):
    assert unknown_names(text)


def test_the_name_check_accepts_what_exists():
    assert (
        unknown_names(
            "`--no-model`, `--prune`, `depends-on`, `tls-key-exchange`, `pqc-engagement`, "
            "`pqc graph E depends-on --asset L`, `model_mode: off`, `no_pqc_support`"
        )
        == []
    )


@pytest.mark.parametrize("name", DOCS)
def test_every_flag_query_pattern_and_skill_named_exists(name):
    assert unknown_names(read(name)) == []


def test_known_limits_list_the_certificate_encoding_limit():
    assert "DER" in sections(read("adoption-guide.md"))["Known limits"]


def test_the_cluster_credential_is_described_as_what_it_can_read():
    body = sections(read("adoption-guide.md"))["Read-only credentials"]
    assert "whole Secret" in body and "namespaced" in body
    row = next(line for line in body.splitlines() if line.startswith("| `k8s`"))
    assert "Private keys" not in row.strip("|").split("|")[-1]


@pytest.mark.parametrize(
    "name,section",
    [("adoption-guide.md", "Authorisation"), ("playbook.md", "1. Scope and authorise")],
)
def test_validate_is_not_said_to_list_everything_without_the_registry_caveat(name, section):
    assert "registr" in sections(read(name))[section]


def test_the_blueprint_describes_the_aws_collector_and_its_gaps():
    rows = [
        line
        for line in read("discovery-guide.md").splitlines()
        if line.startswith("| Cloud provider services")
    ]
    assert len(rows) == 1 and "`aws` collector" in rows[0]
    assert "CloudFront" in rows[0] and "Classic" in rows[0]
    credentials = sections(read("adoption-guide.md"))["Read-only credentials"]
    row = next(line for line in credentials.splitlines() if line.startswith("| `aws`"))
    for action in (
        "kms:ListKeys",
        "kms:DescribeKey",
        "acm:DescribeCertificate",
        "elasticloadbalancing:DescribeListeners",
        "sts:GetCallerIdentity",
    ):
        assert action in row, action
    assert "stretch goal" not in read("discovery-guide.md")


def test_a_commitment_path_is_a_remediation_pattern():
    from pqc.commitments import PATHS

    assert list(PATHS) == PATTERNS


def test_the_worked_example_is_marked_fictional_and_its_files_are_valid(tmp_path, monkeypatch):
    import yaml

    from pqc.accept import _File as AcceptedFile
    from pqc.commitments import _File as CommitmentsFile
    from pqc.engagement import Engagement

    text = read("worked-example.md")
    assert "fictional" in text.split("##")[0] and "not from a run" in text
    blocks = [yaml.safe_load(b) for b in re.findall(r"```yaml\n(.*?)\n```", text, re.S)]
    by_key = {next(k for k in ("name", "accepted", "commitments") if k in b): b for b in blocks}
    assert set(by_key) == {"name", "accepted", "commitments"}
    # The engine requires each repository to be a directory: stand them up.
    for repo in by_key["name"]["scope"]["repos"]:
        (tmp_path / "work" / repo).mkdir(parents=True)
    monkeypatch.chdir(tmp_path / "work")
    engagement = Engagement.model_validate(by_key["name"])
    assert engagement.tier == "medium" and engagement.assets and engagement.exposure
    assert AcceptedFile.model_validate(by_key["accepted"]).accepted
    assert CommitmentsFile.model_validate(by_key["commitments"]).commitments
    # Every host in the example is under a reserved name; nothing real can be contacted.
    assert all(
        host.split(":")[0].endswith(".example")
        for host in engagement.scope.tls + engagement.scope.ldap
    )
