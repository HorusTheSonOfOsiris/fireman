"""The errors raised while loading input."""

from __future__ import annotations

from collections.abc import Sequence

from fireman import model as m


class LoadError(Exception):
    """Raised when input cannot be loaded.

    Attributes:
        problems: Everything that went wrong.
    """

    def __init__(self, problems: tuple[m.Problem, ...]) -> None:
        """Keep the problems and build a one-line-per-problem message.

        Args:
            problems: Everything that went wrong.
        """
        super().__init__("\n".join(str(p) for p in problems))
        self.problems = problems


class DuplicateKeyError(ValueError):
    """A mapping repeats a key.

    Attributes:
        messages: One line per repeat, e.g. ``line 12: duplicate key 'rules'``.
    """

    def __init__(self, messages: Sequence[str]) -> None:
        """Keep every message; the error text has one per line.

        Args:
            messages: One line per repeated key.
        """
        self.messages = tuple(messages)
        super().__init__("\n".join(self.messages))


class NestingError(ValueError):
    """The input is nested too deeply to parse."""

    def __init__(self) -> None:
        """Set the one-line message."""
        super().__init__("nested too deeply")
