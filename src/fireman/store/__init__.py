"""Cache each firewall's findings in SQLite.

Import :class:`~fireman.store.Store` from ``fireman``.
"""

from fireman.store.errors import UnreadableFileError
from fireman.store.store import Store

__all__ = ("Store", "UnreadableFileError")
