"""Compare the fake API and the plugin's call sites with a real Binary Ninja installation.

The real ``binaryninja`` package is never imported (it needs the licensed
native core): its Python sources are parsed with ``ast``.  The module is
skipped when no installation is found; set ``BN_API_PATH`` to the directory
that contains the ``binaryninja`` package to check a specific one.
"""

from __future__ import annotations

import ast
import inspect
import os
from typing import Any

import binaryninja as fake
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _candidates():
    configured = os.environ.get("BN_API_PATH")
    if configured:
        yield configured
    local = os.environ.get("LOCALAPPDATA")
    if local:
        yield os.path.join(local, "Programs", "Vector35", "BinaryNinja", "python")
    yield os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Vector35", "BinaryNinja", "python")
    yield "/Applications/Binary Ninja.app/Contents/Resources/python"
    yield os.path.expanduser("~/binaryninja/python")
    yield "/opt/binaryninja/python"


def _find_api() -> str | None:
    for base in _candidates():
        package = os.path.join(base, "binaryninja")
        if os.path.isfile(os.path.join(package, "binaryview.py")):
            return package
    return None


API = _find_api()
pytestmark = pytest.mark.skipif(API is None, reason="Binary Ninja's Python API sources were not found")

_TREES: dict[str, ast.Module] = {}


def _module(name: str) -> ast.Module:
    if name not in _TREES:
        assert API is not None
        with open(os.path.join(API, name + ".py"), encoding="utf-8") as handle:
            _TREES[name] = ast.parse(handle.read())
    return _TREES[name]


def _definition(module: str, qualname: str) -> ast.AST:
    scope: list[ast.stmt] = _module(module).body
    node: ast.AST | None = None
    for part in qualname.split("."):
        matches = [n for n in scope if isinstance(n, (ast.ClassDef, ast.FunctionDef)) and n.name == part]
        assert matches, f"{module}.{qualname} does not exist in the real API"
        node = matches[0]
        scope = node.body  # type: ignore[attr-defined]
    assert node is not None
    return node


def _parameters(module: str, qualname: str) -> list[str]:
    func = _definition(module, qualname)
    assert isinstance(func, ast.FunctionDef)
    names = [arg.arg for arg in func.args.posonlyargs + func.args.args]
    if names and names[0] in ("self", "cls"):
        names = names[1:]
    return names + [arg.arg for arg in func.args.kwonlyargs]


def _class_members(module: str, cls: str) -> set[str]:
    body = _definition(module, cls).body  # type: ignore[attr-defined]
    members = {node.name for node in body if isinstance(node, ast.FunctionDef)}
    members |= {
        node.target.id for node in body if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name)
    }
    return members


# (real module, qualified name, fake object): every function the plugin calls.
FUNCTIONS: list[tuple[str, str, Any]] = [
    ("plugin", "PluginCommand.register", fake.PluginCommand.register),
    ("plugin", "PluginCommand.register_for_address", fake.PluginCommand.register_for_address),
    ("plugin", "PluginCommand.register_for_function", fake.PluginCommand.register_for_function),
    ("plugin", "BackgroundTaskThread.__init__", fake.BackgroundTaskThread.__init__),
    ("plugin", "BackgroundTaskThread.start", fake.BackgroundTaskThread.start),
    ("settings", "Settings.__init__", fake.Settings.__init__),
    ("settings", "Settings.register_group", fake.Settings.register_group),
    ("settings", "Settings.register_setting", fake.Settings.register_setting),
    ("settings", "Settings.contains", fake.Settings.contains),
    ("settings", "Settings.get_bool", fake.Settings.get_bool),
    ("settings", "Settings.get_integer", fake.Settings.get_integer),
    ("settings", "Settings.get_string", fake.Settings.get_string),
    ("settings", "Settings.set_bool", fake.Settings.set_bool),
    ("settings", "Settings.set_integer", fake.Settings.set_integer),
    ("settings", "Settings.set_string", fake.Settings.set_string),
    ("interaction", "get_text_line_input", fake.get_text_line_input),
    ("interaction", "get_choice_input", fake.get_choice_input),
    ("interaction", "get_open_filename_input", fake.get_open_filename_input),
    ("interaction", "get_save_filename_input", fake.get_save_filename_input),
    ("interaction", "get_directory_name_input", fake.get_directory_name_input),
    ("interaction", "get_address_input", fake.get_address_input),
    ("interaction", "show_message_box", fake.show_message_box),
    ("interaction", "show_markdown_report", fake.show_markdown_report),
    ("log", "log_info", fake.log_info),
    ("log", "log_warn", fake.log_warn),
    ("log", "log_error", fake.log_error),
    ("binaryview", "BinaryView.query_metadata", fake.FakeBinaryView.query_metadata),
    ("binaryview", "BinaryView.store_metadata", fake.FakeBinaryView.store_metadata),
    ("binaryview", "BinaryView.remove_metadata", fake.FakeBinaryView.remove_metadata),
    ("binaryview", "BinaryView.get_basic_blocks_at", fake.FakeBinaryView.get_basic_blocks_at),
    ("binaryview", "BinaryView.get_basic_blocks_starting_at", fake.FakeBinaryView.get_basic_blocks_starting_at),
    ("binaryview", "BinaryView.get_comment_at", fake.FakeBinaryView.get_comment_at),
    ("binaryview", "BinaryView.set_comment_at", fake.FakeBinaryView.set_comment_at),
    ("binaryview", "BinaryView.undoable_transaction", fake.FakeBinaryView.undoable_transaction),
    ("binaryview", "BinaryView.begin_undo_actions", fake.FakeBinaryView.begin_undo_actions),
    ("binaryview", "BinaryView.commit_undo_actions", fake.FakeBinaryView.commit_undo_actions),
    ("binaryview", "BinaryView.revert_undo_actions", fake.FakeBinaryView.revert_undo_actions),
    ("binaryview", "BinaryView.get_function_at", fake.FakeBinaryView.get_function_at),
    ("binaryview", "BinaryView.get_instruction_length", fake.FakeBinaryView.get_instruction_length),
    ("binaryview", "BinaryView.is_offset_executable", fake.FakeBinaryView.is_offset_executable),
    ("binaryview", "BinaryView.create_user_function", fake.FakeBinaryView.create_user_function),
    ("binaryview", "BinaryView.update_analysis", fake.FakeBinaryView.update_analysis),
    ("binaryview", "BinaryView.update_analysis_and_wait", fake.FakeBinaryView.update_analysis_and_wait),
    ("binaryview", "BinaryView.get_sections_at", fake.FakeBinaryView.get_sections_at),
    ("binaryview", "BinaryView.show_markdown_report", fake.FakeBinaryView.show_markdown_report),
    ("binaryview", "BinaryView.read", fake.FakeBinaryView.read),
    ("binaryview", "BinaryView.register_notification", fake.FakeBinaryView.register_notification),
    ("binaryview", "BinaryView.unregister_notification", fake.FakeBinaryView.unregister_notification),
    ("binaryview", "BinaryDataNotification.__init__", fake.BinaryDataNotification.__init__),
    # The handlers the adapter's analysis watch overrides: Binary Ninja calls them as (view, item).
    ("binaryview", "BinaryDataNotification.function_added", fake.BinaryDataNotification.function_added),
    ("binaryview", "BinaryDataNotification.function_removed", fake.BinaryDataNotification.function_removed),
    ("binaryview", "BinaryDataNotification.function_updated", fake.BinaryDataNotification.function_updated),
    ("binaryview", "BinaryDataNotification.symbol_added", fake.BinaryDataNotification.symbol_added),
    ("binaryview", "BinaryDataNotification.symbol_removed", fake.BinaryDataNotification.symbol_removed),
    ("binaryview", "BinaryDataNotification.symbol_updated", fake.BinaryDataNotification.symbol_updated),
    ("__init__", "core_ui_enabled", fake.core_ui_enabled),
    ("basicblock", "BasicBlock.set_user_highlight", fake.FakeBasicBlock.set_user_highlight),
    ("function", "Function.set_user_instr_highlight", fake.FakeFunction.set_user_instr_highlight),
    ("function", "Function.get_instr_highlight", fake.FakeFunction.get_instr_highlight),
]

# Attributes the adapter reads through duck typing.
MEMBERS = [
    (
        "binaryview",
        "BinaryView",
        [
            "start",
            "end",
            "file",
            "functions",
            "image_base",
            "parent_view",
            "segments",
            "sections",
            "view_type",
            "analysis_progress",
            "address_comments",
            "handle",
            "__eq__",  # the index cache compares wrappers of one view by their core object
            "__hash__",
        ],
    ),
    ("binaryview", "Segment", ["start", "end", "executable"]),
    ("binaryview", "Section", ["name", "start", "end"]),
    ("filemetadata", "FileMetadata", ["original_filename", "filename", "session_id", "project_file"]),
    ("project", "ProjectFile", ["name"]),
    ("function", "Function", ["start", "name", "basic_blocks"]),
    (
        "basicblock",
        "BasicBlock",
        ["start", "end", "outgoing_edges", "function", "highlight", "arch", "has_undetermined_outgoing_edges"],
    ),
    ("basicblock", "BasicBlockEdge", ["type", "source", "target", "back_edge", "fall_through"]),
    ("plugin", "BackgroundTask", ["progress", "cancelled", "finished"]),
]

ENUMS = {
    "HighlightStandardColor": fake.HighlightStandardColor,
    "HighlightColorStyle": fake.HighlightColorStyle,
    "BranchType": fake.BranchType,
    "SymbolType": fake.SymbolType,
    "MessageBoxButtonSet": fake.MessageBoxButtonSet,
    "MessageBoxIcon": fake.MessageBoxIcon,
    "MessageBoxButtonResult": fake.MessageBoxButtonResult,
    "SettingsScope": fake.SettingsScope,
    "AnalysisState": fake.AnalysisState,
}


@pytest.mark.parametrize("module, qualname, fake_object", FUNCTIONS, ids=[f"{m}.{q}" for m, q, _ in FUNCTIONS])
def test_fake_signatures_match_the_real_api(module, qualname, fake_object):
    real = _parameters(module, qualname)
    parameters = list(inspect.signature(fake_object).parameters.values())
    if parameters and parameters[0].name in ("self", "cls"):
        parameters = parameters[1:]
    names = [p.name for p in parameters if p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)]
    assert names == real[: len(names)], f"fake {qualname}{names} differs from the real {real}"
    assert len(names) >= len([name for name in real if name != "handle"]), f"fake {qualname} lacks parameters of {real}"


@pytest.mark.parametrize("module, cls, names", MEMBERS, ids=[f"{m}.{c}" for m, c, _ in MEMBERS])
def test_used_members_exist_in_the_real_api(module, cls, names):
    missing = sorted(set(names) - _class_members(module, cls))
    assert not missing, f"{cls} lacks {missing}"


@pytest.mark.parametrize("name", sorted(ENUMS))
def test_enum_values_match_the_real_api(name):
    node = _definition("enums", name)
    real = {
        target.id: statement.value.value
        for statement in node.body  # type: ignore[attr-defined]
        if isinstance(statement, ast.Assign) and isinstance(statement.value, ast.Constant)
        for target in statement.targets
        if isinstance(target, ast.Name)
    }
    assert {key: member.value for key, member in ENUMS[name].__members__.items()} == real


def _flag_values(module: str, cls: str) -> dict[str, int]:
    """Values of an ``IntFlag`` whose members are ``1 << n`` or ``|`` of earlier members."""
    values: dict[str, int] = {}

    def value(node: ast.expr) -> int:
        if isinstance(node, ast.Constant) and isinstance(node.value, int):
            return node.value
        if isinstance(node, ast.Name):
            return values[node.id]
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.LShift, ast.BitOr)):
            left, right = value(node.left), value(node.right)
            return left << right if isinstance(node.op, ast.LShift) else left | right
        raise AssertionError(f"unexpected flag expression {ast.dump(node)}")

    for statement in _definition(module, cls).body:  # type: ignore[attr-defined]
        if isinstance(statement, ast.Assign) and len(statement.targets) == 1:
            target = statement.targets[0]
            if isinstance(target, ast.Name):
                values[target.id] = value(statement.value)
    return values


def test_notification_flags_match_the_real_api():
    real = _flag_values("binaryview", "NotificationType")
    fake_values = {name: member.value for name, member in fake.NotificationType.__members__.items()}
    assert fake_values == {name: real[name] for name in fake_values}
    assert {"FunctionUpdates", "SymbolUpdates"} <= set(fake_values)


def test_notification_is_exported_at_the_top_level():
    # The adapter subclasses bn.BinaryDataNotification and reads bn.NotificationType.
    assert {"BinaryDataNotification", "NotificationType"} <= {
        node.name for node in _module("binaryview").body if isinstance(node, ast.ClassDef)
    }


def test_highlight_color_constructor_matches():
    assert (
        _parameters("highlight", "HighlightColor.__init__")
        == list(inspect.signature(fake.HighlightColor.__init__).parameters)[1:]
    )


def test_query_metadata_raises_key_error_for_missing_keys():
    func = _definition("binaryview", "BinaryView.query_metadata")
    raised = [
        node.exc.func.id
        for node in ast.walk(func)
        if isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call) and isinstance(node.exc.func, ast.Name)
    ]
    assert "KeyError" in raised


def test_get_text_line_input_returns_bytes():
    """Why the plugin decodes the answer: the real function returns ``c_char_p.value``."""
    func = _definition("interaction", "get_text_line_input")
    assert not [node for node in ast.walk(func) if isinstance(node, ast.Attribute) and node.attr == "decode"]


def test_top_level_exports_used_by_the_plugin():
    tree = _module("__init__")
    star_imports = {node.module for node in tree.body if isinstance(node, ast.ImportFrom) and node.names[0].name == "*"}
    assert {
        "plugin",
        "settings",
        "interaction",
        "enums",
        "highlight",
        "binaryview",
        "basicblock",
        "function",
    } <= star_imports
    log_names = {
        alias.name
        for node in tree.body
        if isinstance(node, ast.ImportFrom) and node.module == "log"
        for alias in node.names
    }
    assert {"log_info", "log_warn", "log_error"} <= log_names


def _bn_call_sites() -> list[tuple[str, ast.Call]]:
    calls = []
    for name in ("plugin.py", "bn_adapter.py"):
        with open(os.path.join(ROOT, "coverage_explorer", name), encoding="utf-8") as handle:
            tree = ast.parse(handle.read())
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                continue
            target = node.func
            if isinstance(target.value, ast.Name) and target.value.id == "bn":
                calls.append((target.attr, node))
            elif (
                isinstance(target.value, ast.Attribute)
                and isinstance(target.value.value, ast.Name)
                and target.value.value.id == "bn"
            ):
                calls.append((f"{target.value.attr}.{target.attr}", node))
    return calls


_LOCATIONS = {
    "log_info": "log",
    "log_warn": "log",
    "log_error": "log",
    "show_message_box": "interaction",
    "show_markdown_report": "interaction",
    "get_text_line_input": "interaction",
    "get_choice_input": "interaction",
    "get_open_filename_input": "interaction",
    "get_save_filename_input": "interaction",
    "get_directory_name_input": "interaction",
    "get_address_input": "interaction",
    "PluginCommand.register": "plugin",
    "PluginCommand.register_for_address": "plugin",
    "PluginCommand.register_for_function": "plugin",
    "BackgroundTaskThread.__init__": "plugin",
    "BinaryDataNotification.__init__": "binaryview",
    "core_ui_enabled": "__init__",
    "Settings": None,
    "HighlightColor": None,  # checked by test_highlight_color_constructor_matches
    "HighlightStandardColor": None,  # an enum lookup by value
}


def test_plugin_call_sites_fit_the_real_signatures():
    seen = set()
    for name, call in _bn_call_sites():
        assert name in _LOCATIONS, f"bn.{name} is used but not checked against the real API"
        seen.add(name)
        module = _LOCATIONS[name]
        if module is None:
            continue
        real = _parameters(module, name)
        positional = len(call.args) - (1 if name.endswith("__init__") else 0)  # explicit self
        assert positional <= len(real), f"bn.{name} gets {positional} positional arguments"
        for keyword in call.keywords:
            assert keyword.arg in real, f"bn.{name} has no parameter {keyword.arg!r}"
    assert {"show_message_box", "PluginCommand.register", "PluginCommand.register_for_address", "Settings"} <= seen


def _ui_module() -> str | None:
    if API is None:
        return None
    directory = os.path.join(os.path.dirname(API), "binaryninjaui")
    for name in sorted(os.listdir(directory)) if os.path.isdir(directory) else ():
        if name.startswith("binaryninjaui") and name.endswith((".pyd", ".so")):
            return os.path.join(directory, name)
    return None


def test_the_ui_close_notification_exists():
    """The adapter's close watch relies on these names of the native ``binaryninjaui`` module."""
    path = _ui_module()
    if path is None:
        pytest.skip("the binaryninjaui module was not found")
    with open(path, "rb") as handle:
        data = handle.read()
    for name in (b"UIContextNotification", b"registerNotification", b"OnAfterCloseFile", b"getMetadata"):
        assert name in data, f"binaryninjaui lacks {name.decode()}"
