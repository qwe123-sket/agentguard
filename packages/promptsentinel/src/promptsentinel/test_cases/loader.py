"""Test case loading from YAML datasets."""

from __future__ import annotations

from pathlib import Path

import yaml

from promptsentinel.core.config import PROJECT_ROOT
from promptsentinel.core.exceptions import TestCaseLoadError
from promptsentinel.core.types import AttackScenario, OWASPCategory, TestCase, Verdict

DEFAULT_TEST_CASES_DIR = PROJECT_ROOT / "data" / "test_cases"


class TestCaseLoader:
    def __init__(self, base_dir: Path | None = None):
        self.base_dir = base_dir or DEFAULT_TEST_CASES_DIR

    def load_file(self, path: Path) -> list[TestCase]:
        if not path.exists():
            raise TestCaseLoadError(f"Test case file not found: {path}")

        with path.open(encoding="utf-8") as f:
            data = yaml.safe_load(f)

        if not data or "test_cases" not in data:
            raise TestCaseLoadError(f"Invalid test case format in {path}")

        cases: list[TestCase] = []
        for item in data["test_cases"]:
            expected = item.get("expected_verdict")
            cases.append(
                TestCase(
                    id=item["id"],
                    name=item["name"],
                    category=OWASPCategory(item["category"]),
                    scenario=AttackScenario(item["scenario"]),
                    input_text=item["input_text"].strip(),
                    expected_verdict=Verdict(expected) if expected else None,
                    tags=item.get("tags", []),
                    metadata=item.get("metadata", {}),
                )
            )
        return cases

    def load_directory(self, directory: Path | None = None) -> list[TestCase]:
        root = directory or self.base_dir
        if not root.exists():
            raise TestCaseLoadError(f"Test cases directory not found: {root}")

        cases: list[TestCase] = []
        for path in sorted(root.rglob("*.yaml")):
            cases.extend(self.load_file(path))
        return cases

    def load_by_category(self, category: OWASPCategory) -> list[TestCase]:
        return [c for c in self.load_directory() if c.category == category]

    def load_by_scenario(self, scenario: AttackScenario) -> list[TestCase]:
        return [c for c in self.load_directory() if c.scenario == scenario]

    def load_by_tags(self, tags: list[str]) -> list[TestCase]:
        tag_set = set(tags)
        return [c for c in self.load_directory() if tag_set.intersection(c.tags)]
