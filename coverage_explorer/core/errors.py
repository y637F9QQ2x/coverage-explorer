"""Exception hierarchy of the core.

Failures caused by untrusted input (coverage files, set expressions, stored
state) are reported as :class:`ParseError` or one of its subclasses.  Wrong
argument types and other programming errors raise ``TypeError`` or
``ValueError`` as usual.
"""

from __future__ import annotations

__all__ = [
    "CoverageExplorerError",
    "EvaluationError",
    "ExpressionError",
    "LimitError",
    "ParseError",
    "UnknownSetError",
]


class CoverageExplorerError(Exception):
    """Base class of every error raised on purpose by Coverage Explorer."""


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
