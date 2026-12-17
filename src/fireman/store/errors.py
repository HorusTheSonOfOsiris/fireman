"""Errors raised by the store."""

from pathlib import Path


class UnreadableFileError(Exception):
    """A file to record for a workspace could not be read, so nothing was stored.

    Attributes:
        path: The file.
        reason: Why it could not be read, e.g. ``No such file or directory``.
    """

    def __init__(self, path: Path, reason: str) -> None:
        """Keep the path and reason, and say both in the message.

        Args:
            path: The file.
            reason: Why it could not be read.
        """
        super().__init__(f"cannot read recorded file '{path}': {reason}")
        self.path = path
        self.reason = reason
