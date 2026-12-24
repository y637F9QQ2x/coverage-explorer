"""plugin.json and the repository files must satisfy the extension repository rules."""

from __future__ import annotations

import json
import os
import re

import pytest

from coverage_explorer import __version__

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

REQUIRED = {
    "pluginmetadataversion": int,
    "name": str,
    "type": list,
    "api": list,
    "description": str,
    "longdescription": str,
    "license": dict,
    "platforms": list,
    "installinstructions": dict,
    "dependencies": dict,
    "version": str,
    "author": str,
    "minimumbinaryninjaversion": int,
}
VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
ALLOWED_TYPES = {"core", "ui", "architecture", "binaryview", "helper", "sync"}
FORBIDDEN_NAME_WORDS = ("binary ninja", "binja", "plugin", "extension")
PLATFORMS = ["Darwin", "Linux", "Windows"]
INSTALL_INSTRUCTION = "Install via the Extension Manager (Plugins > Manage Extensions)."
ATTRIBUTION_PHRASES = (
    "co-authored" + "-by",
    "generated with " + "cla" + "ude",
    "anthro" + "pic",
    "chat" + "gpt",
    "open" + "ai",
)
"""Spelled in pieces so that this file does not match itself."""


def _read(name: str) -> str:
    with open(os.path.join(ROOT, name), encoding="utf-8", newline="") as handle:
        return handle.read()


@pytest.fixture(scope="module")
def manifest() -> dict:
    return json.loads(_read("plugin.json"))


def test_required_keys_and_types(manifest):
    for key, kind in REQUIRED.items():
        assert key in manifest, f"missing key {key}"
        value = manifest[key]
        assert isinstance(value, kind) and not isinstance(value, bool), f"{key} has type {type(value).__name__}"
    assert set(manifest) == set(REQUIRED), "unexpected keys in plugin.json"


def test_metadata_version_and_api(manifest):
    assert manifest["pluginmetadataversion"] == 2
    assert manifest["api"] == ["python3"]


def test_types(manifest):
    types = manifest["type"]
    assert types and set(types) <= ALLOWED_TYPES and len(types) == len(set(types))
    assert all(isinstance(item, str) for item in types)
    assert types == ["helper"]


def test_version(manifest):
    assert VERSION_RE.fullmatch(manifest["version"])
    assert manifest["version"] == "1.0.7" == __version__


def test_name(manifest):
    name = manifest["name"]
    assert name == "Coverage Explorer" and name.strip() == name and 0 < len(name) <= 64
    for word in FORBIDDEN_NAME_WORDS:
        assert word not in name.lower(), f"the name must not contain {word!r}"


def test_descriptions(manifest):
    description = manifest["description"]
    assert description == "Code coverage overlay with set algebra"
    assert 0 < len(description) <= 50 and "\n" not in description


def test_longdescription_is_the_extension_manager_page(manifest):
    """100 or more characters: the Extension Manager shows this text instead of README.md."""
    from coverage_explorer import plugin

    long = manifest["longdescription"]
    assert 100 <= len(long) < 4000 and long == long.strip()
    assert "## Features" in long and "## Usage" in long
    assert "Plugins > Coverage Explorer" in long and f"Settings > {plugin.TITLE}" in long
    for label, *_ in plugin._GLOBAL_COMMANDS:
        assert label in long, f"longdescription does not mention {label!r}"
    assert plugin.ADDRESS_COMMAND in long and plugin.FUNCTION_COMMAND in long
    # Links would have to be absolute there (no relative README links); this text needs none.
    assert "](" not in long and "<" not in long
    for name in ("DynamoRIO", "Lighthouse", "Markus Gaasedelen", "bncov", "ForAllSecure", "not affiliated"):
        assert name in long, name
    assert "Kazuma Matsumoto" not in long


def test_platforms_and_install_instructions(manifest):
    assert manifest["platforms"] == PLATFORMS
    instructions = manifest["installinstructions"]
    assert sorted(instructions) == PLATFORMS
    assert all(isinstance(text, str) and text.strip() for text in instructions.values())
    assert all(text == INSTALL_INSTRUCTION for text in instructions.values())


def test_license_matches_the_license_file(manifest):
    license_info = manifest["license"]
    assert set(license_info) == {"name", "text"} and license_info["name"] == "MIT"
    on_disk = _read("LICENSE")
    assert "\r" not in on_disk and license_info["text"] == on_disk
    assert on_disk.startswith("MIT License\n\nCopyright (c) 2026 Kazuma Matsumoto\n\nPermission is hereby granted")
    assert on_disk.rstrip().endswith("OTHER DEALINGS IN THE\nSOFTWARE.")


def test_author_dependencies_and_minimum_version(manifest):
    assert manifest["author"] == "Kazuma Matsumoto"
    assert manifest["dependencies"] == {}
    assert manifest["minimumbinaryninjaversion"] == 10601
    assert not os.path.exists(os.path.join(ROOT, "requirements.txt"))


def test_manifest_file_encoding():
    raw = _read("plugin.json")
    assert not raw.startswith("\ufeff") and raw.endswith("\n")


def test_repository_layout():
    for name in ("plugin.json", "LICENSE", "README.md", "__init__.py", ".gitignore", "pyproject.toml"):
        assert os.path.isfile(os.path.join(ROOT, name)), name
    for name in ("__init__.py", "plugin.py", "bn_adapter.py", "core/__init__.py"):
        assert os.path.isfile(os.path.join(ROOT, "coverage_explorer", name)), name
    for name in ("parsers.py", "matching.py", "mapping.py", "algebra.py", "frontier.py", "exporters.py"):
        assert os.path.isfile(os.path.join(ROOT, "coverage_explorer", "core", name)), name


def test_gitignore_entries():
    entries = set(_read(".gitignore").split())
    assert {"__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/", ".coverage"} <= entries
    assert "htmlcov/" in entries


def test_gitattributes_forces_lf():
    with open(os.path.join(ROOT, ".gitattributes"), "rb") as handle:
        assert handle.read() == b"* text=auto eol=lf\n"


def test_pytest_configuration():
    text = _read("pyproject.toml")
    assert "[tool.pytest.ini_options]" in text
    assert 'testpaths = ["tests"]' in text
    assert 'addopts = "--import-mode=importlib -q"' in text


def test_coverage_configuration_enforces_the_core_threshold():
    text = _read("pyproject.toml")
    assert text.startswith("# Coverage Explorer is a Binary Ninja plugin, not an installable Python distribution.")
    assert "[tool.coverage.run]" in text and "[tool.coverage.report]" in text
    assert 'source = ["coverage_explorer"]' in text and "branch = true" in text
    assert 'include = ["coverage_explorer/core/*"]' in text and "fail_under = 90" in text
    assert "[project]" not in text


def test_ci_runs_the_full_matrix_and_release_uses_the_plugin_action():
    ci = _read(os.path.join(".github", "workflows", "ci.yml"))
    assert "os: [ubuntu-latest, windows-latest]" in ci
    assert "macos" not in ci.lower()
    assert 'python-version: ["3.10", "3.11", "3.12", "3.13"]' in ci and "fail-fast: false" in ci
    assert "python -m coverage run -m pytest tests/ -v" in ci and "python -m coverage report" in ci
    release = _read(os.path.join(".github", "workflows", "release.yml"))
    assert "Vector35/plugin_actions@v1" in release


def test_no_ai_attribution_in_the_shipped_files():
    for name in ("README.md", "plugin.json", "pyproject.toml", "LICENSE"):
        lowered = _read(name).lower()
        for phrase in ATTRIBUTION_PHRASES:
            assert phrase not in lowered, f"{name} mentions {phrase!r}"


def test_readme_describes_the_commands_that_exist():
    from coverage_explorer import plugin

    readme = _read("README.md")
    for label, *_ in plugin._GLOBAL_COMMANDS:
        assert label in readme, f"README does not mention {label!r}"
    assert plugin.ADDRESS_COMMAND in readme and plugin.FUNCTION_COMMAND in readme
    assert "## Quick start" in readme and "## Troubleshooting" in readme and "drrun -t drcov" in readme
    for key, properties in plugin.SETTINGS:
        assert key in readme, f"README does not document {key}"
        assert properties["title"] in readme, f"README does not name the setting {properties['title']!r}"
    assert "BN_API_PATH" in readme and "COVERAGE_EXPLORER_PERF" in readme  # every opt-in test variable
    assert "python -m coverage run -m pytest tests/ -v" in readme
    for target in re.findall(r"!\[[^\]]*\]\(([^)]+)\)", readme):
        assert target.startswith("https://"), target


PRIOR_ART = (
    # (name, link, author, license) of every project the README credits
    ("DynamoRIO", "https://github.com/DynamoRIO/dynamorio", "the DynamoRIO project", "(BSD)"),
    ("Lighthouse", "https://github.com/gaasedelen/lighthouse", "Markus Gaasedelen", "(MIT)"),
    ("bncov", "https://github.com/ForAllSecure/bncov", "ForAllSecure", "(MIT)"),
    ("Ariadne", "https://github.com/seeinglogic/ariadne", "Mark Griffin", "(MIT)"),
    ("QEMU", "https://www.qemu.org/", "Ivanov Arkady", "GPL-2.0-or-later"),
)


def _prior_art_section() -> str:
    return _read("README.md").split("\n## Prior art\n", 1)[1].split("\n## ", 1)[0]


def test_readme_credits_prior_art():
    readme = _read("README.md")
    assert "\n## Prior art\n" in readme
    prior_art = _prior_art_section()
    items = prior_art.split("\n- ")[1:]
    assert len(items) == len(PRIOR_ART)
    for (name, link, author, license_name), item in zip(PRIOR_ART, items):
        # Each credited project: linked, with its authors and its license.
        assert f"[{name}]({link})" in item and author in item and license_name in item, name
    flat = " ".join(prior_art.split())
    for needle in (
        "No code from these projects is used; this implementation follows the public format documentation",
        "not affiliated with or endorsed by DynamoRIO, Lighthouse, bncov, Ariadne, QEMU or their authors",
        "sincere thanks",
        "a modest complement to them",
        "not as a replacement",
    ):
        assert needle in flat, needle
    # No priority, uniqueness or superiority claims about the plugin, and nothing said against other tools.
    claims = re.compile(r"\b(first|only|best|unique|unlike)\b[^.\n]{0,40}\b(plugin|extension|tool|implementation)", re.I)
    assert not claims.search(readme), claims.search(readme)
    assert not re.search(r"\b(the first|the only|first-ever)\b", readme, re.I)
    boasts = r"\b(better|best|faster|superior|more accurate|more complete|outperform\w*|lack\w*|limited|outdated)\b"
    assert not re.search(boasts, prior_art, re.I), re.search(boasts, prior_art, re.I)


def test_readme_license_section_is_the_short_form():
    readme = _read("README.md")
    assert readme.endswith("\n## License\n\nMIT, see [LICENSE](LICENSE).\n")
    assert "Kazuma Matsumoto" not in readme  # the name is formal metadata only (LICENSE, plugin.json)


def test_tests_ship_no_unexplained_data_files():
    """Test inputs are generated by the tests; a bundled data file would need a PROVENANCE.md beside it."""
    for directory, subdirectories, files in os.walk(os.path.join(ROOT, "tests")):
        subdirectories[:] = [name for name in subdirectories if name not in ("__pycache__", ".pytest_cache")]
        data = [name for name in files if not name.endswith(".py")]
        assert not data or "PROVENANCE.md" in files, (directory, data)
