"""Exception hierarchy of the core.

Failures caused by untrusted input (coverage files, set expressions, stored
state) are reported as :class:`ParseError` or one of its subclasses.  Wrong
argument types and other programming errors raise ``TypeError`` or
``ValueError`` as usual.  Long loops take an optional ``cancelled`` callable
and raise :class:`OperationCancelled` when it returns true (see
:func:`check_cancelled`).
"""

from __future__ import annotations

from typing import Callable

__all__ = [
    "CANCEL_CHECK_INTERVAL",
    "CoverageExplorerError",
    "EvaluationError",
    "ExpressionError",
    "LimitError",
    "NewerStateError",
    "OperationCancelled",
    "ParseError",
    "UnknownSetError",
    "check_cancelled",
]

CANCEL_CHECK_INTERVAL = 256
"""Long loops ask whether they were cancelled once per this many items."""


class CoverageExplorerError(Exception):
    """Base class of every error raised on purpose by Coverage Explorer."""


class OperationCancelled(CoverageExplorerError):
    """The user cancelled the operation."""


def check_cancelled(cancelled: Callable[[], bool] | None, count: int, what: str) -> None:
    """Raise :class:`OperationCancelled` when ``cancelled()`` is true.

    ``count`` is the number of items done so far; ``cancelled`` is asked for
    the first item and then once every :data:`CANCEL_CHECK_INTERVAL` items.
    ``what`` completes the message ``cancelled while ...``.
    """
    if cancelled is not None and count % CANCEL_CHECK_INTERVAL == 0 and cancelled():
        raise OperationCancelled(f"cancelled while {what}")


class ParseError(CoverageExplorerError, ValueError):
    """Malformed input.

    ``offset`` is a byte offset into binary input and ``line`` a 1-based line
    number into text input, when known.
    """

    def __init__(self, message: str, *, offset: int | None = None, line: int | None = None) -> None:
        self.message = message
        self.offset = offset
        self.line = line
        super().__init__(self._render())

    def _render(self) -> str:
        where = []
        if self.line is not None:
            where.append(f"line {self.line}")
        if self.offset is not None:
            where.append(f"offset {self.offset:#x}")
        return f"{self.message} ({', '.join(where)})" if where else self.message


class LimitError(ParseError):
    """The input exceeds a hard safety limit (size, count or length)."""


class NewerStateError(ParseError):
    """Stored state was written by a newer version of Coverage Explorer: it is not corrupt, only unreadable here."""


class ExpressionError(ParseError):
    """A set expression is malformed; ``position`` is a 0-based character index."""

    def __init__(self, message: str, position: int | None = None) -> None:
        self.position = position
        super().__init__(message)

    def _render(self) -> str:
        if self.position is None:
            return self.message
        return f"{self.message} at position {self.position}"


class EvaluationError(CoverageExplorerError, ValueError):
    """A well-formed set expression cannot be evaluated."""


class UnknownSetError(EvaluationError, LookupError):
    """No coverage set has the requested name."""
