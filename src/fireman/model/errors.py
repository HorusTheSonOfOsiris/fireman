"""Errors raised by the models, with their problems kept apart."""

from collections.abc import Iterable
from typing import NamedTuple

from fireman.model.problem import Problem
from fireman.model.rule import Rule


class Issue(NamedTuple):
    """One cross-check problem, kept in parts so it can be told as text or as data.

    Attributes:
        scope: Where the problem is, or ``None`` if it belongs to no scope.
        where: Start of the full text, which says where the problem is; may be empty.
        message: What is wrong.
        rule: Rule the problem is in, if any.
        field: Field of ``rule`` the problem is in.
    """

    scope: str | None
    where: str
    message: str
    rule: Rule | None = None
    field: str | None = None

    @property
    def text(self) -> str:
        """The problem as one line of the full text."""
        subject = self.where
        if self.rule is not None:
            subject = f"{subject} rule {self.rule.label} {self.field}:".strip()
        return f"{subject} {self.message}" if subject else self.message

    @property
    def problem(self) -> Problem:
        """The problem as data. A rule's problem names the rule and its field."""
        if self.rule is None:
            return Problem(resource="inventory", index=None, scope=self.scope, message=self.message)
        return Problem(
            resource="rules",
            index=None,
            loc=() if self.field is None else (self.field,),
            scope=self.scope,
            message=self.message,
            order_id=self.rule.order_id,
            name=self.rule.name,
        )


class InventoryError(ValueError):
    """The cross-object checks of an :class:`Inventory` failed.

    The message is the full text, one problem per line. ``problems`` holds the
    same problems with their scope set and that part left out of the message.

    Attributes:
        problems: One problem per line of the message.
    """

    def __init__(self, issues: Iterable[Issue]) -> None:
        """Keep the issues and build the full text from them.

        Args:
            issues: Every problem the checks found.
        """
        issues = list(issues)
        super().__init__("\n".join(i.text for i in issues))
        self.problems = tuple(i.problem for i in issues)
