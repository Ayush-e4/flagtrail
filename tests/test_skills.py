"""The Agent Skills in skills/ follow the spec (agentskills.io/specification)."""

import re
from pathlib import Path

import pytest

SKILLS = sorted((Path(__file__).resolve().parents[1] / "skills").glob("*/SKILL.md"))
NAME = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")


def frontmatter(text: str) -> dict[str, str]:
    """Top-level `key: value` lines between the --- fences (enough for the fields checked here)."""
    head = text.split("---", 2)[1]
    return {m[1]: m[2].strip().strip('"') for m in re.finditer(r"^([a-z-]+):[ \t]*(.*)$", head, re.M)}


@pytest.mark.parametrize("skill", SKILLS, ids=lambda p: p.parent.name)
def test_skill_follows_the_spec(skill: Path) -> None:
    text = skill.read_text(encoding="utf-8")
    assert text.startswith("---\n"), "SKILL.md starts with YAML frontmatter"
    meta = frontmatter(text)
    name, description = meta.get("name", ""), meta.get("description", "")
    assert NAME.match(name) and len(name) <= 64, name
    assert name == skill.parent.name, "name must match the skill's directory"
    assert 1 <= len(description) <= 1024, len(description)
    assert len(meta.get("compatibility", "")) <= 500
    assert len(text.splitlines()) < 500, "keep SKILL.md under 500 lines"
    for ref in re.findall(r"\]\(((?:references|scripts|assets)/[^)]+)\)", text):
        assert (skill.parent / ref).is_file(), f"{name} links to missing {ref}"


def test_there_are_skills() -> None:
    assert {s.parent.name for s in SKILLS} >= {"flagtrail", "flag-incident-response"}
