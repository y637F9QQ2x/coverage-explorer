"""A small, inspectable stand-in for the Binary Ninja Python API (tests only).

Only what Coverage Explorer touches is modelled, with the real signatures
(``test_api_conformance.py`` compares them with an installed Binary Ninja):
``get_text_line_input`` returns ``bytes``, ``get_choice_input`` encodes its
choices with the ``charmap`` codec, ``query_metadata`` raises ``KeyError`` for
a missing key and ``set_user_highlight`` rejects anything that is not a
``HighlightStandardColor`` or ``HighlightColor``, like the real functions.
Everything records what happened so tests can assert on it; :func:`reset`
clears all recorded state.
"""

from __future__ import annotations

import contextlib
import copy
import enum
import itertools
import json
from typing import Any, Callable, Iterator

FAKE = True

# ----------------------------------------------------------------- enums
# Member names and numbers of the public Binary Ninja Python API enumerations the plugin uses (an interface
# the plugin must match, not code); test_api_conformance.py checks them against an installed Binary Ninja.


class HighlightColorStyle(enum.IntEnum):
    StandardHighlightColor = 0
    MixedHighlightColor = 1
    CustomHighlightColor = 2


class HighlightStandardColor(enum.IntEnum):
    NoHighlightColor = 0
    BlueHighlightColor = 1
    GreenHighlightColor = 2
    CyanHighlightColor = 3
    RedHighlightColor = 4
    MagentaHighlightColor = 5
    YellowHighlightColor = 6
    OrangeHighlightColor = 7
    WhiteHighlightColor = 8
    BlackHighlightColor = 9


class BranchType(enum.IntEnum):
    UnconditionalBranch = 0
    FalseBranch = 1
    TrueBranch = 2
    CallDestination = 3
    FunctionReturn = 4
    SystemCall = 5
    IndirectBranch = 6
    ExceptionBranch = 7
    UnresolvedBranch = 127
    UserDefinedBranch = 128


class SymbolType(enum.IntEnum):
    FunctionSymbol = 0
    ImportAddressSymbol = 1
    ImportedFunctionSymbol = 2
    DataSymbol = 3
    ImportedDataSymbol = 4
    ExternalSymbol = 5
    LibraryFunctionSymbol = 6
    SymbolicFunctionSymbol = 7
    LocalLabelSymbol = 8


class MessageBoxButtonSet(enum.IntEnum):
    OKButtonSet = 0
    YesNoButtonSet = 1
    YesNoCancelButtonSet = 2


class MessageBoxIcon(enum.IntEnum):
    InformationIcon = 0
    QuestionIcon = 1
    WarningIcon = 2
    ErrorIcon = 3


class MessageBoxButtonResult(enum.IntEnum):
    NoButton = 0
    YesButton = 1
    OKButton = 2
    CancelButton = 3


class SettingsScope(enum.IntFlag):
    SettingsInvalidScope = 0
    SettingsAutoScope = 1
    SettingsDefaultScope = 2
    SettingsUserScope = 4
    SettingsProjectScope = 8
    SettingsResourceScope = 16


class AnalysisState(enum.IntEnum):
    InitialState = 0
    HoldState = 1
    IdleState = 2
    DiscoveryState = 3
    DisassembleState = 4
    AnalyzeState = 5
    ExtendedAnalyzeState = 6


class AnalysisProgress:
    """Mirror of ``binaryninja.binaryview.AnalysisProgress``."""

    def __init__(self, state: AnalysisState, count: int = 0, total: int = 0) -> None:
        self.state = state
        self.count = count
        self.total = total


class NotificationType(enum.IntFlag):
    """The members of ``binaryninja.binaryview.NotificationType`` that the plugin uses (same values)."""

    NotificationBarrier = 1 << 0
    FunctionAdded = 1 << 4
    FunctionRemoved = 1 << 5
    FunctionUpdated = 1 << 6
    SymbolAdded = 1 << 16
    SymbolRemoved = 1 << 17
    SymbolUpdated = 1 << 18
    FunctionLifetime = FunctionAdded | FunctionRemoved
    FunctionUpdates = FunctionLifetime | FunctionUpdated
    SymbolLifetime = SymbolAdded | SymbolRemoved
    SymbolUpdates = SymbolLifetime | SymbolUpdated


class BinaryDataNotification:
    """``binaryninja.binaryview.BinaryDataNotification``: every handler does nothing by default."""

    def __init__(self, notifications: NotificationType | None = None) -> None:
        self.notifications = notifications

    def function_added(self, view: Any, func: Any) -> None:
        pass

    def function_removed(self, view: Any, func: Any) -> None:
        pass

    def function_updated(self, view: Any, func: Any) -> None:
        pass

    def symbol_added(self, view: Any, sym: Any) -> None:
        pass

    def symbol_removed(self, view: Any, sym: Any) -> None:
        pass

    def symbol_updated(self, view: Any, sym: Any) -> None:
        pass


_NOTIFICATION_FLAGS = {
    "function_added": NotificationType.FunctionAdded,
    "function_removed": NotificationType.FunctionRemoved,
    "function_updated": NotificationType.FunctionUpdated,
    "symbol_added": NotificationType.SymbolAdded,
    "symbol_removed": NotificationType.SymbolRemoved,
    "symbol_updated": NotificationType.SymbolUpdated,
}


class LogLevel(enum.IntEnum):
    DebugLog = 0
    InfoLog = 1
    WarningLog = 2
    ErrorLog = 3
    AlertLog = 4


# -------------------------------------------------------------- highlight


class HighlightColor:
    """Mirror of ``binaryninja.highlight.HighlightColor``."""

    def __init__(self, color=None, mix_color=None, mix=None, red=None, green=None, blue=None, alpha=255):
        self.alpha = alpha
        self.color = None
        self.mix_color = None
        self.mix = None
        self.red = self.green = self.blue = None
        if red is not None and green is not None and blue is not None:
            self._style = HighlightColorStyle.CustomHighlightColor
            self.red, self.green, self.blue = red, green, blue
        elif mix_color is not None and mix is not None:
            self._style = HighlightColorStyle.MixedHighlightColor
            self.color = HighlightStandardColor.NoHighlightColor if color is None else color
            self.mix_color, self.mix = mix_color, mix
        else:
            self._style = HighlightColorStyle.StandardHighlightColor
            self.color = HighlightStandardColor.NoHighlightColor if color is None else color

    @property
    def style(self) -> HighlightColorStyle:
        return self._style

    def __eq__(self, other: object) -> bool:
        if isinstance(other, HighlightStandardColor):
            return self._style == HighlightColorStyle.StandardHighlightColor and self.color == other
        if not isinstance(other, HighlightColor):
            return NotImplemented
        return (self._style, self.color, self.mix_color, self.mix, self.red, self.green, self.blue, self.alpha) == (
            other._style,
            other.color,
            other.mix_color,
            other.mix,
            other.red,
            other.green,
            other.blue,
            other.alpha,
        )

    def __hash__(self) -> int:
        return hash((self._style, self.color, self.red, self.green, self.blue, self.alpha))

    def __repr__(self) -> str:
        return f"<color: {self.color!r}>"


def _as_highlight(color: Any) -> HighlightColor:
    if isinstance(color, HighlightStandardColor):
        return HighlightColor(color)
    if isinstance(color, HighlightColor):
        return color
    raise ValueError("Specified color is not one of HighlightStandardColor, HighlightColor")


# ---------------------------------------------------------------- logging

logs: list[tuple[str, str]] = []


def _log(level: str, text: Any) -> None:
    logs.append((level, str(text)))


def log_debug(text: Any, logger: str = "") -> None:
    _log("debug", text)


def log_info(text: Any, logger: str = "") -> None:
    _log("info", text)


def log_warn(text: Any, logger: str = "") -> None:
    _log("warn", text)


def log_error(text: Any, logger: str = "") -> None:
    _log("error", text)


def log_alert(text: Any, logger: str = "") -> None:
    _log("alert", text)


def find_logs(level: str) -> list[str]:
    return [text for kind, text in logs if kind == level]


# ------------------------------------------------------------ main thread

_ui_enabled = True


def core_ui_enabled() -> bool:
    return _ui_enabled


def set_ui_enabled(value: bool) -> None:
    global _ui_enabled
    _ui_enabled = bool(value)


def execute_on_main_thread(func: Callable[[], Any]) -> None:
    func()


def execute_on_main_thread_and_wait(func: Callable[[], Any]) -> None:
    func()


def is_main_thread() -> bool:
    return True


# ---------------------------------------------------------- PluginCommand


class PluginCommand:
    """Records every registration in ``PluginCommand.registered``."""

    registered: list[dict[str, Any]] = []

    @classmethod
    def _record(cls, kind: str, name: str, description: str, action: Any, is_valid: Any) -> None:
        if not isinstance(name, str) or not name:
            raise TypeError("name must be a non-empty str")
        if not isinstance(description, str):
            raise TypeError("description must be a str")
        if not callable(action):
            raise TypeError("action must be callable")
        if is_valid is not None and not callable(is_valid):
            raise TypeError("is_valid must be callable or None")
        cls.registered.append(
            {"kind": kind, "name": name, "description": description, "action": action, "is_valid": is_valid}
        )

    @classmethod
    def register(cls, name: str, description: str, action: Callable[..., Any], is_valid: Any = None) -> None:
        cls._record("global", name, description, action, is_valid)

    @classmethod
    def register_for_address(
        cls, name: str, description: str, action: Callable[..., Any], is_valid: Any = None
    ) -> None:
        cls._record("address", name, description, action, is_valid)

    @classmethod
    def register_for_range(cls, name: str, description: str, action: Callable[..., Any], is_valid: Any = None) -> None:
        cls._record("range", name, description, action, is_valid)

    @classmethod
    def register_for_function(
        cls, name: str, description: str, action: Callable[..., Any], is_valid: Any = None
    ) -> None:
        cls._record("function", name, description, action, is_valid)

    @classmethod
    def names(cls) -> list[str]:
        return [entry["name"] for entry in cls.registered]

    @classmethod
    def find(cls, name: str) -> dict[str, Any]:
        for entry in cls.registered:
            if entry["name"] == name:
                return entry
        raise KeyError(name)

    @classmethod
    def reset(cls) -> None:
        cls.registered.clear()


# --------------------------------------------------------------- Settings


class Settings:
    """Dict-backed settings shared by every instance, like the default schema."""

    groups: dict[str, str] = {}
    schema: dict[str, dict[str, Any]] = {}
    values: dict[str, Any] = {}
    _TYPES = {"array": list, "boolean": bool, "number": (int, float), "string": str, "object": dict}

    def __init__(self, instance_id: str = "default", handle: Any = None) -> None:
        self.instance_id = instance_id

    def register_group(self, group: str, title: str) -> bool:
        if not isinstance(group, str) or not group or not isinstance(title, str):
            return False
        Settings.groups[group] = title
        return True

    def register_setting(self, key: str, properties: str) -> bool:
        if not isinstance(key, str) or "." not in key or key in Settings.schema:
            return False
        if key.split(".", 1)[0] not in Settings.groups:
            return False
        try:
            parsed = json.loads(properties)
        except (TypeError, ValueError):
            return False
        if not isinstance(parsed, dict):
            return False
        if not all(isinstance(parsed.get(name), str) for name in ("title", "type", "description")):
            return False
        expected = self._TYPES.get(parsed["type"])
        if expected is None:
            return False
        if "default" in parsed:
            default = parsed["default"]
            if isinstance(default, bool) and parsed["type"] != "boolean":
                return False
            if not isinstance(default, expected):
                return False
            if "enum" in parsed and default not in parsed["enum"]:
                return False
        Settings.schema[key] = parsed
        return True

    def contains(self, key: str) -> bool:
        return key in Settings.schema

    def _get(self, key: str, fallback: Any) -> Any:
        if key in Settings.values:
            return Settings.values[key]
        if key in Settings.schema:
            return Settings.schema[key].get("default", fallback)
        return fallback

    def get_bool(self, key: str, resource: Any = None) -> bool:
        return bool(self._get(key, False))

    def get_double(self, key: str, resource: Any = None) -> float:
        return float(self._get(key, 0.0))

    def get_integer(self, key: str, resource: Any = None) -> int:
        return int(self._get(key, 0))

    def get_string(self, key: str, resource: Any = None) -> str:
        return str(self._get(key, ""))

    def get_string_list(self, key: str, resource: Any = None) -> list[str]:
        return [str(item) for item in self._get(key, [])]

    def _set(self, key: str, value: Any) -> bool:
        if key not in Settings.schema:
            return False
        Settings.values[key] = value
        return True

    def set_bool(
        self, key: str, value: bool, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope
    ) -> bool:
        return self._set(key, bool(value))

    def set_double(
        self, key: str, value: float, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope
    ) -> bool:
        return self._set(key, float(value))

    def set_integer(
        self, key: str, value: int, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope
    ) -> bool:
        return self._set(key, int(value))

    def set_string(
        self, key: str, value: str, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope
    ) -> bool:
        return self._set(key, str(value))

    @classmethod
    def reset(cls) -> None:
        cls.groups.clear()
        cls.schema.clear()
        cls.values.clear()


# ------------------------------------------------------- background tasks


class BackgroundTask:
    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False, handle: Any = None) -> None:
        self._progress = initial_progress_text
        self.progress_history = [initial_progress_text]
        self.can_cancel = can_cancel
        self._cancelled = False
        self._finished = False

    @property
    def progress(self) -> str:
        return self._progress

    @progress.setter
    def progress(self, value: str) -> None:
        self._progress = str(value)
        self.progress_history.append(self._progress)
        limit = BackgroundTaskThread.cancel_after_updates
        if limit is not None and len(self.progress_history) - 1 >= limit:
            self._cancelled = True

    @property
    def finished(self) -> bool:
        return self._finished

    @finished.setter
    def finished(self, value: bool) -> None:
        if value:
            self.finish()

    def finish(self) -> None:
        self._finished = True

    @property
    def cancelled(self) -> bool:
        return self._cancelled

    @cancelled.setter
    def cancelled(self, value: bool) -> None:
        if value:
            self.cancel()

    def cancel(self) -> None:
        self._cancelled = True


class BackgroundTaskThread(BackgroundTask):
    """``start()`` runs ``run()`` synchronously so that tests are deterministic."""

    started: list[BackgroundTaskThread] = []
    cancel_after_updates: int | None = None
    """Test hook: mark tasks as cancelled after this many progress updates."""

    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        BackgroundTask.__init__(self, initial_progress_text, can_cancel)

    def run(self) -> None:
        pass

    def start(self) -> None:
        BackgroundTaskThread.started.append(self)
        try:
            self.run()
        finally:
            self.finish()

    def join(self, timeout: float | None = None) -> None:
        pass


# ------------------------------------------------------------ interaction

_answers: dict[str, list[Any]] = {}
interaction_calls: list[tuple[str, tuple[Any, ...]]] = []
reports: list[dict[str, Any]] = []
message_boxes: list[dict[str, Any]] = []


def queue_answers(function_name: str, *values: Any) -> None:
    """Script the next return values of an interaction function."""
    _answers.setdefault(function_name, []).extend(values)


def _answer(function_name: str, default: Any = None) -> Any:
    queue = _answers.get(function_name)
    if queue:
        return queue.pop(0)
    return default


def pending_answers() -> dict[str, list[Any]]:
    return {name: list(values) for name, values in _answers.items() if values}


def get_text_line_input(prompt: str, title: str) -> bytes | None:
    interaction_calls.append(("get_text_line_input", (prompt, title)))
    value = _answer("get_text_line_input")
    return value.encode("utf-8") if isinstance(value, str) else value


def get_choice_input(prompt: str, title: str, choices: list[str]) -> int | None:
    for choice in choices:
        str(choice).encode("charmap")  # the real function does this and fails the same way
    interaction_calls.append(("get_choice_input", (prompt, title, list(choices))))
    value = _answer("get_choice_input")
    if value is not None and not 0 <= value < len(choices):
        raise AssertionError(f"scripted choice {value} is out of range for {choices}")
    return value


def get_open_filename_input(prompt: str, ext: str = "") -> str | None:
    interaction_calls.append(("get_open_filename_input", (prompt, ext)))
    return _answer("get_open_filename_input")


def get_save_filename_input(prompt: str, ext: str = "", default_name: str = "") -> str | None:
    interaction_calls.append(("get_save_filename_input", (prompt, ext, default_name)))
    return _answer("get_save_filename_input")


def get_directory_name_input(prompt: str, default_name: str = "") -> str | None:
    interaction_calls.append(("get_directory_name_input", (prompt, default_name)))
    return _answer("get_directory_name_input")


def get_address_input(prompt: str, title: str) -> int | None:
    interaction_calls.append(("get_address_input", (prompt, title)))
    return _answer("get_address_input")


def show_message_box(
    title: str,
    text: str,
    buttons: MessageBoxButtonSet = MessageBoxButtonSet.OKButtonSet,
    icon: MessageBoxIcon = MessageBoxIcon.InformationIcon,
) -> MessageBoxButtonResult:
    message_boxes.append({"title": title, "text": text, "buttons": buttons, "icon": icon})
    default = (
        MessageBoxButtonResult.OKButton
        if buttons == MessageBoxButtonSet.OKButtonSet
        else MessageBoxButtonResult.NoButton
    )
    return _answer("show_message_box", default)


def show_markdown_report(title: str, contents: str, plaintext: str = "") -> None:
    reports.append({"kind": "markdown", "title": title, "contents": contents, "plaintext": plaintext})


def show_plain_text_report(title: str, contents: str) -> None:
    reports.append({"kind": "text", "title": title, "contents": contents, "plaintext": contents})


# ----------------------------------------------------------------- symbols


class Symbol:
    def __init__(
        self,
        sym_type: Any,
        addr: int,
        short_name: str,
        full_name: str | None = None,
        raw_name: str | None = None,
        *args: Any,
        **kwargs: Any,
    ) -> None:
        self.type = SymbolType(sym_type) if isinstance(sym_type, int) else sym_type
        self.address = addr
        self.short_name = short_name
        self.full_name = full_name if full_name is not None else short_name
        self.raw_name = raw_name if raw_name is not None else self.full_name

    @property
    def name(self) -> str:
        return self.full_name

    def __repr__(self) -> str:
        return f"<{self.type.name}: {self.full_name!r} @ {self.address:#x}>"


# ------------------------------------------------------------------- files

_session_ids = itertools.count(1)


class FakeFileMetadata:
    def __init__(self, filename: str = "", original_filename: str | None = None) -> None:
        self.filename = filename
        self.original_filename = filename if original_filename is None else original_filename
        self.session_id = next(_session_ids)
        self.project_file: Any = None


class FakeProjectFile:
    def __init__(self, name: str) -> None:
        self.name = name


class FakeSegment:
    def __init__(
        self,
        start: int,
        length: int,
        data_offset: int = 0,
        data_length: int | None = None,
        *,
        readable: bool = True,
        writable: bool = False,
        executable: bool = False,
    ) -> None:
        self.start = start
        self.length = length
        self.end = start + length
        self.data_offset = data_offset
        self.data_length = length if data_length is None else data_length
        self.readable = readable
        self.writable = writable
        self.executable = executable


class FakeSection:
    def __init__(self, name: str, start: int, length: int) -> None:
        self.name = name
        self.start = start
        self.length = length
        self.end = start + length


# ------------------------------------------------------------- code model


class FakeBasicBlockEdge:
    """Same fields as ``binaryninja.basicblock.BasicBlockEdge``."""

    def __init__(
        self,
        type: BranchType,
        source: FakeBasicBlock,
        target: FakeBasicBlock,
        back_edge: bool = False,
        fall_through: bool = False,
    ) -> None:
        self.type = type
        self.source = source
        self.target = target
        self.back_edge = back_edge
        self.fall_through = fall_through


class FakeBasicBlock:
    def __init__(self, function: FakeFunction, start: int, end: int) -> None:
        self.function = function
        self.view = function.view
        self._start = start
        self._end = end
        self._outgoing: list[FakeBasicBlockEdge] = []
        self._incoming: list[FakeBasicBlockEdge] = []
        self._highlight = HighlightColor(HighlightStandardColor.NoHighlightColor)
        self.highlight_calls = 0
        self.undetermined = False

    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._end

    @property
    def length(self) -> int:
        return self._end - self._start

    def __len__(self) -> int:
        return self.length

    def __contains__(self, address: int) -> bool:
        return self._start <= address < self._end

    @property
    def arch(self) -> None:
        return None

    @property
    def has_undetermined_outgoing_edges(self) -> bool:
        return self.undetermined

    @property
    def outgoing_edges(self) -> list[FakeBasicBlockEdge]:
        if self.view.broken:
            raise RuntimeError("the view is broken")
        return list(self._outgoing)

    @property
    def incoming_edges(self) -> list[FakeBasicBlockEdge]:
        return list(self._incoming)

    @property
    def highlight(self) -> HighlightColor:
        return self._highlight

    @highlight.setter
    def highlight(self, value: Any) -> None:
        self.set_user_highlight(value)

    def set_user_highlight(self, color: Any) -> None:
        self._highlight = _as_highlight(color)
        self.highlight_calls += 1

    def set_auto_highlight(self, color: Any) -> None:
        self._highlight = _as_highlight(color)

    def __repr__(self) -> str:
        return f"<block: {self._start:#x}-{self._end:#x}>"


class FakeFunction:
    def __init__(self, view: FakeBinaryView, start: int, name: str | None = None) -> None:
        self.view = view
        self._start = start
        self._name = name
        self._blocks: list[FakeBasicBlock] = []
        self.instr_highlights: dict[int, HighlightColor] = {}
        self._comments: dict[int, str] = {}

    @property
    def start(self) -> int:
        return self._start

    @property
    def name(self) -> str:
        return self._name if self._name is not None else f"sub_{self._start:x}"

    @property
    def symbol(self) -> Symbol:
        return Symbol(SymbolType.FunctionSymbol, self._start, self.name)

    @property
    def basic_blocks(self) -> list[FakeBasicBlock]:
        if self.view.broken:
            raise RuntimeError("the view is broken")
        return list(self._blocks)

    @property
    def lowest_address(self) -> int:
        return min((block.start for block in self._blocks), default=self._start)

    @property
    def highest_address(self) -> int:
        return max((block.end - 1 for block in self._blocks), default=self._start)

    @property
    def arch(self) -> None:
        return None

    def get_basic_block_at(self, addr: int, arch: Any = None) -> FakeBasicBlock | None:
        for block in self._blocks:
            if addr in block:
                return block
        return None

    def set_user_instr_highlight(self, addr: int, color: Any, arch: Any = None) -> None:
        self.instr_highlights[addr] = _as_highlight(color)

    def get_instr_highlight(self, addr: int, arch: Any = None) -> HighlightColor:
        return self.instr_highlights.get(addr, HighlightColor(HighlightStandardColor.NoHighlightColor))

    def get_comment_at(self, addr: int) -> str:
        return self._comments.get(addr, "")

    def set_comment_at(self, addr: int, comment: str) -> None:
        if comment:
            self._comments[addr] = comment
        else:
            self._comments.pop(addr, None)

    def __repr__(self) -> str:
        return f"<func: {self.name}@{self._start:#x}>"


# ------------------------------------------------------------- BinaryView

_METADATA_TYPES = (str, int, float, bool, bytes, list, tuple, dict)


class FakeBinaryView:
    """A bytearray-backed view with functions, metadata, comments and undo."""

    def __init__(
        self,
        data: bytes = b"",
        *,
        start: int = 0,
        length: int | None = None,
        file: FakeFileMetadata | None = None,
        filename: str = "",
        segments: list[FakeSegment] | None = None,
        sections: list[FakeSection] | None = None,
        view_type: str = "Raw",
        image_base: int | None = None,
        parent: FakeBinaryView | None = None,
    ) -> None:
        self._data = bytearray(data)
        self._start = start
        self._length = len(self._data) if length is None else length
        self.file = file if file is not None else FakeFileMetadata(filename)
        self._segments = list(segments or [])
        self._sections = {section.name: section for section in (sections or [])}
        self._functions: list[FakeFunction] = []
        self._symbols: dict[int, Symbol] = {}
        self._metadata: dict[str, Any] = {}
        self._comments: dict[int, str] = {}
        self.view_type = view_type
        self.transactions: list[str] = []
        self.metadata_writes: list[str] = []
        self.broken = False
        self._undo_states: dict[str, Any] = {}
        self._image_base = image_base
        self._parent = parent
        self.instruction_lengths: dict[int, int] = {}
        self.default_instruction_length = 4
        self.analysis_state = AnalysisState.IdleState
        self.analysis_waits = 0
        self.on_analysis_wait: Callable[[], None] | None = None
        # update_analysis: how often it was called; a hook set here decides the analysis state instead of the
        # fake finishing the analysis at once (which counts as a wait, like update_analysis_and_wait).
        self.analysis_updates = 0
        self.on_analysis_update: Callable[[], None] | None = None
        self.committed: list[Any] = []
        # Off by default: most tests change the fake's internals directly, which Binary Ninja never reports.
        self.notifications_enabled = False
        self._notifications: list[BinaryDataNotification] = []
        # The core object: shared by every wrapper of this view (see ``wrapper``); ``None`` once disposed.
        self.handle: Any = object()
        self._core = self.handle

    def wrapper(self) -> FakeBinaryView:
        """Another Python wrapper of the same core view, like the one Binary Ninja makes for every command.

        It shares the data, the analysis and the registered notifications (Binary Ninja delivers them per
        core view), but is a distinct object.
        """
        return copy.copy(self)

    def dispose(self) -> None:
        """What ``BinaryView._cleanup`` does (leaving a ``with`` block): unregister everything, drop the handle."""
        self._notifications.clear()
        self.handle = None

    # Like Binary Ninja: wrappers compare and hash by their core object.
    def __eq__(self, other: object) -> bool:
        if not isinstance(other, FakeBinaryView):
            return NotImplemented
        if self.handle is None or other.handle is None:
            raise ReferenceError("BinaryView has been disposed")
        return self._core is other._core

    def __hash__(self) -> int:
        if self.handle is None:
            raise ReferenceError("BinaryView has been disposed")
        return hash(self._core)

    # -- notifications

    def register_notification(self, notify: BinaryDataNotification) -> None:
        if not self.notifications_enabled:
            raise NotImplementedError("this fake view does not send notifications")
        if notify not in self._notifications:
            self._notifications.append(notify)

    def unregister_notification(self, notify: BinaryDataNotification) -> None:
        if notify in self._notifications:
            self._notifications.remove(notify)

    def notify(self, event: str, item: Any) -> None:
        """Deliver ``event`` (``"function_updated"``, ...) to the registered notifications that asked for it."""
        flag = _NOTIFICATION_FLAGS[event]
        for notification in list(self._notifications):
            wanted = notification.notifications
            if wanted is None or wanted & flag:
                getattr(notification, event)(self, item)

    # -- geometry and bytes

    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + self._length

    @property
    def length(self) -> int:
        return self._length

    def __len__(self) -> int:
        return self._length

    @property
    def image_base(self) -> int:
        return self._start if self._image_base is None else self._image_base

    @property
    def parent_view(self) -> FakeBinaryView | None:
        return self._parent

    @property
    def analysis_progress(self) -> AnalysisProgress:
        return AnalysisProgress(self.analysis_state)

    def update_analysis(self) -> None:
        self.analysis_updates += 1
        if self.on_analysis_update is not None:
            self.on_analysis_update()
            return
        self.update_analysis_and_wait()

    def update_analysis_and_wait(self) -> None:
        self.analysis_waits += 1
        if self.on_analysis_wait is not None:
            self.on_analysis_wait()
        self.analysis_state = AnalysisState.IdleState

    def get_instruction_length(self, addr: int, arch: Any = None) -> int:
        return self.instruction_lengths.get(addr, self.default_instruction_length)

    def is_offset_executable(self, addr: int) -> bool:
        if not self._segments:
            return self._start <= addr < self.end
        return any(segment.executable and segment.start <= addr < segment.end for segment in self._segments)

    def get_sections_at(self, addr: int) -> list[FakeSection]:
        return [section for section in self._sections.values() if section.start <= addr < section.end]

    def create_user_function(self, addr: int, plat: Any = None) -> FakeFunction | None:
        if self.get_function_at(addr) is not None:
            return None
        return self.add_function(addr, None, [(addr, addr + self.get_instruction_length(addr), [])])

    def show_markdown_report(self, title: str, contents: str, plaintext: str = "") -> None:
        reports.append(
            {"kind": "markdown", "title": title, "contents": contents, "plaintext": plaintext, "view": self}
        )

    @property
    def segments(self) -> list[FakeSegment]:
        return list(self._segments)

    @property
    def sections(self) -> dict[str, FakeSection]:
        return dict(self._sections)

    def read(self, addr: int, length: int) -> bytes:
        offset = addr - self._start
        if length <= 0 or offset < 0 or offset >= len(self._data):
            return b""
        return bytes(self._data[offset : offset + length])

    def write(self, addr: int, data: bytes, except_on_relocation: bool = True) -> int:
        offset = addr - self._start
        if offset < 0 or offset > len(self._data):
            return 0
        count = min(len(data), len(self._data) - offset)
        self._data[offset : offset + count] = data[:count]
        return count

    # -- functions and blocks

    def add_function(
        self,
        start: int,
        name: str | None = None,
        blocks: list[tuple[int, int, list[int]]] | None = None,
    ) -> FakeFunction:
        """Create a function from ``(start, end, successor starts)`` triples."""
        function = FakeFunction(self, start, name)
        triples = blocks if blocks is not None else [(start, start + 1, [])]
        by_start = {}
        for block_start, block_end, _ in triples:
            block = FakeBasicBlock(function, block_start, block_end)
            function._blocks.append(block)
            by_start[block_start] = block
        for block_start, _, successors in triples:
            source = by_start[block_start]
            for successor in successors:
                if successor not in by_start:
                    raise ValueError(f"successor {successor:#x} is not a block of the function")
                target = by_start[successor]
                kind = BranchType.UnconditionalBranch if len(successors) == 1 else BranchType.TrueBranch
                edge = FakeBasicBlockEdge(kind, source, target, back_edge=successor <= block_start)
                source._outgoing.append(edge)
                target._incoming.append(edge)
        self._functions.append(function)
        self.notify("function_added", function)
        return function

    @property
    def functions(self) -> list[FakeFunction]:
        if self.broken:
            raise RuntimeError("the view is broken")
        return list(self._functions)

    def get_function_at(self, addr: int, plat: Any = None) -> FakeFunction | None:
        for function in self._functions:
            if function.start == addr:
                return function
        return None

    def get_functions_at(self, addr: int) -> list[FakeFunction]:
        return [function for function in self._functions if function.start == addr]

    def get_functions_containing(self, addr: int, plat: Any = None) -> list[FakeFunction]:
        return [function for function in self._functions if function.get_basic_block_at(addr) is not None]

    def get_basic_blocks_at(self, addr: int) -> list[FakeBasicBlock]:
        if self.broken:
            raise RuntimeError("the view is broken")
        return [block for function in self._functions for block in function._blocks if addr in block]

    def get_basic_blocks_starting_at(self, addr: int) -> list[FakeBasicBlock]:
        if self.broken:
            raise RuntimeError("the view is broken")
        return [block for function in self._functions for block in function._blocks if block.start == addr]

    def all_blocks(self) -> list[FakeBasicBlock]:
        return [block for function in self._functions for block in function._blocks]

    # -- symbols

    def define_user_symbol(self, sym: Symbol) -> None:
        event = "symbol_updated" if sym.address in self._symbols else "symbol_added"
        self._symbols[sym.address] = sym
        self.notify(event, sym)

    def get_symbol_at(self, addr: int, namespace: Any = None) -> Symbol | None:
        return self._symbols.get(addr)

    def get_symbols(self, start: int | None = None, length: int | None = None, namespace: Any = None) -> list[Symbol]:
        return [self._symbols[address] for address in sorted(self._symbols)]

    # -- metadata

    def store_metadata(self, key: str, md: Any, flags: Any = None, isAuto: bool | None = None) -> None:
        if self.broken:
            raise RuntimeError("the view is broken")
        if not isinstance(key, str):
            raise TypeError("key must be a str")
        if not isinstance(md, _METADATA_TYPES):
            raise ValueError(f"{type(md).__name__} cannot be stored as metadata")
        self._metadata[key] = copy.deepcopy(md)
        self.metadata_writes.append(key)

    def query_metadata(self, key: str) -> Any:
        if self.broken:
            raise RuntimeError("the view is broken")
        if key not in self._metadata:
            raise KeyError(key)
        return copy.deepcopy(self._metadata[key])

    def get_metadata(self, key: str, default: Any = None) -> Any:
        return copy.deepcopy(self._metadata.get(key, default))

    def remove_metadata(self, key: str) -> None:
        self._metadata.pop(key, None)

    @property
    def metadata(self) -> dict[str, Any]:
        return copy.deepcopy(self._metadata)

    # -- comments

    def get_comment_at(self, addr: int) -> str:
        return self._comments.get(addr, "")

    def set_comment_at(self, addr: int, comment: str) -> None:
        if not isinstance(comment, str):
            raise TypeError("comment must be a str")
        if comment:
            self._comments[addr] = comment
        else:
            self._comments.pop(addr, None)

    @property
    def address_comments(self) -> dict[int, str]:
        return dict(self._comments)

    # -- undo

    def _snapshot(self) -> Any:
        highlights = {id(block): block._highlight for block in self.all_blocks()}
        instructions = {id(function): dict(function.instr_highlights) for function in self._functions}
        return (dict(self._comments), highlights, copy.deepcopy(self._metadata), instructions, list(self._functions))

    def _restore(self, snapshot: Any) -> None:
        comments, highlights, metadata, instructions, functions = snapshot
        self._comments = comments
        for function in self._functions:
            if function not in functions:
                self.notify("function_removed", function)
        for function in functions:
            if function not in self._functions:
                self.notify("function_added", function)
        self._functions = functions
        for block in self.all_blocks():
            block._highlight = highlights.get(id(block), block._highlight)
        for function in self._functions:
            function.instr_highlights = instructions.get(id(function), function.instr_highlights)
        if metadata is not None:
            self._metadata = metadata

    def undo(self) -> None:
        """Test hook: revert the last committed undo step like Edit > Undo (metadata is kept)."""
        if not self.committed:
            raise AssertionError("nothing to undo")
        comments, highlights, _, instructions, functions = self.committed.pop()
        self._restore((comments, highlights, None, instructions, functions))

    @contextlib.contextmanager
    def undoable_transaction(self) -> Iterator[None]:
        snapshot = self._snapshot()
        try:
            yield
        except BaseException:
            self._restore(snapshot)
            self.transactions.append("revert")
            raise
        self.transactions.append("commit")
        self.committed.append(snapshot)

    def begin_undo_actions(self, anonymous_allowed: bool = True) -> str:
        state = f"state-{len(self._undo_states)}"
        self._undo_states[state] = self._snapshot()
        return state

    def commit_undo_actions(self, id: str | None = None) -> None:
        self._undo_states.pop(id or "", None)
        self.transactions.append("commit")

    def revert_undo_actions(self, id: str | None = None) -> None:
        snapshot = self._undo_states.pop(id or "", None)
        if snapshot is not None:
            self._restore(snapshot)
        self.transactions.append("revert")


BinaryView = FakeBinaryView
FileMetadata = FakeFileMetadata
Segment = FakeSegment
Section = FakeSection
BasicBlock = FakeBasicBlock
BasicBlockEdge = FakeBasicBlockEdge
Function = FakeFunction


# ------------------------------------------------------------------ reset


def reset() -> None:
    """Forget every registration, setting, log line, answer and report."""
    PluginCommand.reset()
    Settings.reset()
    logs.clear()
    _answers.clear()
    interaction_calls.clear()
    reports.clear()
    message_boxes.clear()
    BackgroundTaskThread.started.clear()
    BackgroundTaskThread.cancel_after_updates = None
    set_ui_enabled(True)
