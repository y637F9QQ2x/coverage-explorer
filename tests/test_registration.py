"""The entry point must work under whatever folder name Binary Ninja installs it as."""

from __future__ import annotations

import importlib.util
import os
import sys
import uuid

import binaryninja as bn
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXPECTED_COMMANDS = {
    "Coverage Explorer\\Load Coverage File...",
    "Coverage Explorer\\Load Coverage Directory...",
    "Coverage Explorer\\Combine Coverage Sets...",
    "Coverage Explorer\\Rename Coverage Set...",
    "Coverage Explorer\\Highlight Coverage Set...",
    "Coverage Explorer\\Clear Highlight",
    "Coverage Explorer\\Show Coverage Report...",
    "Coverage Explorer\\Show Coverage Frontier...",
    "Coverage Explorer\\Comment Coverage Frontier...",
    "Coverage Explorer\\Remove Frontier Comments",
    "Coverage Explorer\\Create Functions at Unanalysed Coverage...",
    "Coverage Explorer\\Export Coverage Report...",
    "Coverage Explorer\\Export Coverage Frontier...",
    "Coverage Explorer\\Export Coverage Set...",
    "Coverage Explorer\\Remove Coverage Set...",
    "Coverage Explorer\\List Coverage Sets",
    "Coverage Explorer\\Show Coverage at Address",
    "Coverage Explorer\\Show Function Coverage",
}


def _load_root(name: str):
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(ROOT, "__init__.py"), submodule_search_locations=[ROOT]
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def package_name():
    name = "installed_" + uuid.uuid4().hex[:12]
    yield name
    for key in [key for key in sys.modules if key == name or key.startswith(name + ".")]:
        del sys.modules[key]


def _plugin(package_name: str):
    return sys.modules[f"{package_name}.coverage_explorer.plugin"]


def test_registers_under_a_random_package_name(package_name):
    _load_root(package_name)
    names = bn.PluginCommand.names()
    assert len(names) == len(set(names)) and set(names) == EXPECTED_COMMANDS
    kinds = {entry["name"]: entry["kind"] for entry in bn.PluginCommand.registered}
    assert kinds["Coverage Explorer\\Show Coverage at Address"] == "address"
    assert kinds["Coverage Explorer\\Show Function Coverage"] == "function"
    assert sum(kind == "global" for kind in kinds.values()) == 16
    plugin = _plugin(package_name)
    assert plugin._REGISTERED is True
    assert bn.Settings.groups == {"coverage_explorer": "Coverage Explorer"}
    assert set(bn.Settings.schema) == {key for key, _ in plugin.SETTINGS}
    assert not bn.find_logs("warn") and not bn.find_logs("error")
    # Everything really lives under the random name: nothing is imported by absolute name.
    for module in (
        "core.parsers",
        "core.algebra",
        "core.matching",
        "core.mapping",
        "core.frontier",
        "core.exporters",
        "bn_adapter",
    ):
        assert f"{package_name}.coverage_explorer.{module}" in sys.modules


def test_second_register_call_is_a_no_op(package_name):
    _load_root(package_name)
    plugin = _plugin(package_name)
    registered = list(bn.PluginCommand.registered)
    schema = dict(bn.Settings.schema)
    assert plugin.register() is False
    assert plugin.register() is False
    assert bn.PluginCommand.registered == registered and bn.Settings.schema == schema


def test_two_installations_do_not_share_registration_state(package_name):
    _load_root(package_name)
    count = len(bn.PluginCommand.registered)
    other = package_name + "_copy"
    try:
        _load_root(other)
        assert len(bn.PluginCommand.registered) == 2 * count  # a separate copy registers its own commands
    finally:
        for key in [key for key in sys.modules if key == other or key.startswith(other + ".")]:
            del sys.modules[key]


def test_missing_binaryninja_is_tolerated(package_name, monkeypatch):
    monkeypatch.setitem(sys.modules, "binaryninja", None)
    _load_root(package_name)  # the ImportError is swallowed by the entry point
    assert bn.PluginCommand.registered == []


def test_other_import_errors_are_not_hidden(package_name, monkeypatch):
    # A broken module inside the plugin must reach Binary Ninja's log, not silently hide the plugin.
    broken = f"{package_name}.coverage_explorer.bn_adapter"
    monkeypatch.setitem(sys.modules, broken, None)
    with pytest.raises(ImportError) as caught:
        _load_root(package_name)
    assert caught.value.name == broken
    assert bn.PluginCommand.registered == []


def test_a_standalone_import_of_the_entry_point_is_tolerated():
    # Tools such as linters may import the file outside any package: the relative import fails quietly.
    name = "standalone_" + uuid.uuid4().hex[:12]
    path = os.path.join(ROOT, "__init__.py")
    spec = importlib.util.spec_from_file_location(name, path, submodule_search_locations=None)
    assert spec is not None and spec.loader is not None and spec.submodule_search_locations is None
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    finally:
        sys.modules.pop(name, None)
    assert not module.__package__ and bn.PluginCommand.registered == []


def test_registered_callbacks_are_guarded(package_name):
    _load_root(package_name)
    for entry in bn.PluginCommand.registered:
        assert hasattr(entry["action"], "__wrapped__"), entry["name"]
        args = (object(), 0) if entry["kind"] in ("address", "function") else (object(),)
        if entry["is_valid"] is not None:
            assert entry["is_valid"](*args) is False
        if entry["name"].endswith("Load Coverage File..."):
            bn.queue_answers("get_open_filename_input", None)
        if entry["name"].endswith("Load Coverage Directory..."):
            bn.queue_answers("get_directory_name_input", None)
        entry["action"](*args)  # a broken view is reported, never raised
    assert bn.find_logs("error")
