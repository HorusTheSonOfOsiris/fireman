"""Errors raised by the models, with their problems kept apart."""

from collections.abc import Iterable
from typing import NamedTuple

from fireman.model.problem import Problem


class Issue(NamedTuple):
    """One cross-check problem: its scope, the full-text prefix and the local message."""

    scope: str | None
    where: str
    message: str


class InventoryError(ValueError):
    """The cross-object checks of an :class:`Inventory` failed.

    The message is the full text, one problem per line. ``problems`` holds the
    same problems with their scope set and that part left out of the message.

    Attributes:
        problems: One problem per line of the message.
    """

    def __init__(self, issues: Iterable[Issue]) -> None:
        """Keep the issues and build the full text from them."""
        issues = list(issues)
        super().__init__("\n".join(f"{i.where} {i.message}" if i.where else i.message for i in issues))
        self.problems = tuple(
            Problem(resource="inventory", index=None, scope=i.scope, message=i.message) for i in issues
        )
