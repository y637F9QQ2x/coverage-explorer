"""Static checks of the engineering rules (nothing is executed)."""

from __future__ import annotations

import ast
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE = os.path.join(ROOT, "coverage_explorer")


def _python_files(base: str) -> list[str]:
    found = []
    for directory, subdirectories, files in os.walk(base):
        subdirectories[:] = sorted(name for name in subdirectories if name != "__pycache__")
        found.extend(os.path.join(directory, name) for name in sorted(files) if name.endswith(".py"))
    return found


PACKAGE_FILES = [os.path.join(ROOT, "__init__.py")] + _python_files(PACKAGE)
CORE_FILES = _python_files(os.path.join(PACKAGE, "core"))
TEST_FILES = _python_files(os.path.join(ROOT, "tests"))
BN_FILES = {os.path.join(PACKAGE, "bn_adapter.py"), os.path.join(PACKAGE, "plugin.py")}


def _rel(path: str) -> str:
    return os.path.relpath(path, ROOT).replace(os.sep, "/")


def _tree(path: str) -> ast.Module:
    with open(path, encoding="utf-8") as handle:
        return ast.parse(handle.read(), filename=path)


def _imports(tree: ast.AST) -> list[tuple[int, str, list[str]]]:
    result = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            result += [(0, alias.name, []) for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            result.append((node.level, node.module or "", [alias.name for alias in node.names]))
    return result


def test_file_lists_are_complete():
    names = {_rel(path) for path in CORE_FILES}
    assert {
        "coverage_explorer/core/parsers.py",
        "coverage_explorer/core/matching.py",
        "coverage_explorer/core/mapping.py",
        "coverage_explorer/core/algebra.py",
        "coverage_explorer/core/frontier.py",
        "coverage_explorer/core/exporters.py",
    } <= names
    assert len(TEST_FILES) > 10


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_uses_only_the_standard_library(path):
    for level, module, _ in _imports(_tree(path)):
        if level:
            continue
        top = module.split(".")[0]
        assert top != "binaryninja", f"{_rel(path)} imports binaryninja"
        assert top in sys.stdlib_module_names, f"{_rel(path)} imports the non-standard module {module}"


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_has_no_module_level_mutable_state(path):
    for node in _tree(path).body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if [getattr(target, "id", None) for target in targets] == ["__all__"]:
                continue
            value = node.value
            assert not isinstance(value, (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp)), (
                f"{_rel(path)}:{node.lineno} defines mutable module-level state"
            )
    for node in ast.walk(_tree(path)):
        assert not isinstance(node, ast.Global), f"{_rel(path)}:{node.lineno} uses 'global'"


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=_rel)
def test_package_imports_are_relative(path):
    for level, module, _ in _imports(_tree(path)):
        if level:
            continue
        top = module.split(".")[0]
        assert top != "coverage_explorer", f"{_rel(path)} imports the package by its absolute name"
        if top in ("binaryninja", "binaryninjaui"):
            assert path in BN_FILES, f"{_rel(path)} must not import {top}"
        else:
            assert top in sys.stdlib_module_names, f"{_rel(path)} imports {module}"


def test_entry_point_has_the_required_shape():
    tree = _tree(os.path.join(ROOT, "__init__.py"))
    (handler,) = [node for node in tree.body if isinstance(node, ast.Try)]
    first = handler.body[0]
    assert isinstance(first, ast.ImportFrom) and first.level == 1
    assert first.module == "coverage_explorer.plugin"
    assert [(alias.name, alias.asname) for alias in first.names] == [("register", "_r")]
    call = handler.body[1]
    assert isinstance(call, ast.Expr) and isinstance(call.value, ast.Call) and call.value.func.id == "_r"
    assert [type(handler.handlers[0].type).__name__, handler.handlers[0].type.id] == ["Name", "ImportError"]


DANGEROUS_CALLS = {"eval", "exec", "compile", "__import__", "breakpoint", "input"}
DANGEROUS_MODULES = {
    "subprocess",
    "socket",
    "ssl",
    "urllib",
    "http",
    "ftplib",
    "smtplib",
    "telnetlib",
    "xmlrpc",
    "requests",
    "pickle",
    "marshal",
    "shelve",
    "ctypes",
    "multiprocessing",
    "webbrowser",
    "asyncio",
}
DANGEROUS_OS = {
    "system", "popen", "spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnv", "spawnve", "spawnvp", "spawnvpe",
    "execl", "execle", "execlp", "execlpe", "execv", "execve", "execvp", "execvpe", "posix_spawn", "posix_spawnp",
    "startfile", "fork", "forkpty", "remove", "unlink", "rmdir", "removedirs",
}
DELETE_ALLOWED = {(os.path.join(PACKAGE, "bn_adapter.py"), "_remove_own_temporary")}
"""The one deletion: the helper that removes the temporary file a write_file call created itself (O_EXCL)."""


def _functions_with_calls(tree: ast.AST):
    """``(function name, call)`` for every call, once per function that encloses it (nested ones included)."""
    for function in [node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]:
        for node in ast.walk(function):
            if isinstance(node, ast.Call):
                yield function.name, node


def _os_call(node: ast.Call) -> str:
    """The name of the dangerous ``os`` function ``node`` calls, else ``""``."""
    func = node.func
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id == "os":
        return func.attr if func.attr in DANGEROUS_OS else ""
    return ""


def _violations(tree: ast.AST, path: str) -> list[str]:
    """Dynamic code, processes, network and file deletions in ``tree`` (the source at ``path``)."""
    found = []
    for level, module, _ in _imports(tree):
        if not level and module.split(".")[0] in DANGEROUS_MODULES:
            found.append(f"{_rel(path)} imports {module}")
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id in DANGEROUS_CALLS:
                found.append(f"{_rel(path)}:{node.lineno} calls {func.id}")
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.attr in ("unlink", "rmtree"):
                found.append(f"{_rel(path)}:{node.lineno} deletes files with {func.value.id}.{func.attr}")
    inside: set[int] = set()
    for name, node in _functions_with_calls(tree):
        called = _os_call(node)
        if called:
            inside.add(id(node))
            if (path, name) not in DELETE_ALLOWED:
                found.append(f"{_rel(path)}:{node.lineno} calls os.{called} in {name}")
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and _os_call(node) and id(node) not in inside:
            found.append(f"{_rel(path)}:{node.lineno} calls os.{_os_call(node)} outside any function")
    return found


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=_rel)
def test_no_dynamic_code_processes_or_network(path):
    """No dynamic code, processes, network or file deletions (but the one allowed in DELETE_ALLOWED)."""
    assert _violations(_tree(path), path) == []


def test_the_deletion_check_allows_only_the_own_temporary_helper():
    adapter = os.path.join(PACKAGE, "bn_adapter.py")
    allowed = "import os\ndef _remove_own_temporary(temporary):\n    os.remove(temporary.path)\n"
    assert _violations(ast.parse(allowed), adapter) == []
    for source in (
        # unlink is refused even where removal is allowed
        "import os\ndef _remove_own_temporary(temporary):\n    os.unlink(temporary.path)\n",
        "import os\ndef write_file(path):\n    os.remove(path)\n",  # write_file deletes only through the helper
        "import os\ndef export(path):\n    os.remove(path)\n",
        "import os\ndef _remove_own_temporary(temporary):\n    def later():\n        os.remove(temporary.path)\n",
        "import os\nos.remove('x')\n",
        "import shutil\ndef clean(path):\n    shutil.rmtree(path)\n",
        "import pathlib\ndef clean(path):\n    path.unlink()\n",
        "import os\ndef run():\n    os.posix_spawn('x', [], {})\n",
        "import asyncio\n",
        "from xmlrpc import client\n",
    ):
        assert _violations(ast.parse(source), adapter), source
    other = os.path.join(PACKAGE, "plugin.py")
    assert _violations(ast.parse(allowed), other)  # the exception names one function of one file


def test_the_only_deletion_is_the_own_temporary_helper_and_write_file_uses_it():
    deleting = set()
    for path in PACKAGE_FILES:
        for name, node in _functions_with_calls(_tree(path)):
            if _os_call(node) in ("remove", "unlink", "rmdir", "removedirs"):
                deleting.add((path, name))
    assert deleting == DELETE_ALLOWED  # exactly one function deletes files, and it is the allowlisted helper
    adapter = _tree(os.path.join(PACKAGE, "bn_adapter.py"))
    (write_file,) = [node for node in adapter.body if isinstance(node, ast.FunctionDef) and node.name == "write_file"]
    called = {node.func.id for node in ast.walk(write_file) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
    assert "_remove_own_temporary" in called and "_create_own_temporary" in called


@pytest.mark.parametrize("path", PACKAGE_FILES + TEST_FILES, ids=_rel)
def test_sources_parse_with_the_python_310_grammar(path):
    with open(path, encoding="utf-8") as handle:
        ast.parse(handle.read(), filename=path, feature_version=(3, 10))


NEWER_NAMES = {
    ("typing", "Self"),
    ("typing", "override"),
    ("typing", "Never"),
    ("typing", "LiteralString"),
    ("typing", "assert_never"),
    ("typing", "reveal_type"),
    ("typing", "TypeVarTuple"),
    ("typing", "Unpack"),
    ("datetime", "UTC"),
    ("itertools", "batched"),
    ("enum", "StrEnum"),
    ("contextlib", "chdir"),
    ("hashlib", "file_digest"),
    ("asyncio", "TaskGroup"),
}


@pytest.mark.parametrize("path", PACKAGE_FILES + TEST_FILES, ids=_rel)
def test_no_apis_newer_than_python_310(path):
    tree = _tree(path)
    for _, module, names in _imports(tree):
        assert module.split(".")[0] != "tomllib", f"{_rel(path)} imports tomllib"
        for name in names:
            assert (module, name) not in NEWER_NAMES, f"{_rel(path)} imports {module}.{name}"
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            assert (node.value.id, node.attr) not in NEWER_NAMES, f"{_rel(path)}:{node.lineno}"
        if isinstance(node, ast.Name):
            assert node.id not in {"ExceptionGroup", "BaseExceptionGroup"}, f"{_rel(path)}:{node.lineno}"
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            assert not getattr(node, "type_params", None), f"{_rel(path)}:{node.lineno} uses PEP 695 generics"
        assert type(node).__name__ not in {"TypeAlias", "TryStar"}, f"{_rel(path)}:{node.lineno}"


@pytest.mark.parametrize("path", PACKAGE_FILES + TEST_FILES, ids=_rel)
def test_modules_with_code_use_postponed_annotations(path):
    tree = _tree(path)
    if not any(isinstance(node, (ast.FunctionDef, ast.ClassDef)) for node in tree.body):
        return
    assert any(
        isinstance(node, ast.ImportFrom)
        and node.module == "__future__"
        and any(alias.name == "annotations" for alias in node.names)
        for node in tree.body
    ), f"{_rel(path)} lacks 'from __future__ import annotations'"


def test_the_fake_api_is_the_one_under_test():
    import binaryninja

    assert getattr(binaryninja, "FAKE", False)
    assert os.path.abspath(binaryninja.__file__).startswith(os.path.join(ROOT, "tests", "fake_binaryninja"))
