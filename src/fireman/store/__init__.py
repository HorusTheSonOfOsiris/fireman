"""Cache each firewall's findings in SQLite."""

from fireman.store.errors import UnreadableFileError
from fireman.store.store import Store

__all__ = ("Store", "UnreadableFileError")
