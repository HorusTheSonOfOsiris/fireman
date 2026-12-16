"""Shared base for the compiled policy's mixins."""

from __future__ import annotations

from typing import TYPE_CHECKING

from fireman import model as m

if TYPE_CHECKING:
    from fireman.bdd import BDD
    from fireman.core.compiled import State
    from fireman.model.types import DefaultActionT


class PolicyBase:
    """What the mixins read from :class:`~fireman.core.compiled.CompiledPolicy`, plus helpers they share."""

    if TYPE_CHECKING:
        # Read-only, as on the frozen CompiledPolicy that provides them.
        @property
        def bdd(self) -> BDD:
            """Manager every rule's traffic set comes from."""
            ...

        @property
        def states(self) -> tuple[State, ...]:
            """The running totals after each rule."""
            ...

        @property
        def default_action(self) -> DefaultActionT:
            """What happens to traffic no rule matches; the last state, unless ``unknown``."""
            ...

        @property
        def universe(self) -> m.TrafficSet | None:
            """Traffic to consider; ``None`` means all traffic."""
            ...

    @property
    def _explicit(self) -> tuple[State, ...]:
        """States of the policy's own rules, without the default action."""
        return self.states if self.default_action == "unknown" else self.states[:-1]

    def _id(self, index: int) -> m.RuleId:
        """Id of ``states[index]``."""
        return self.states[index].id

    def _residual_before(self, index: int) -> m.TrafficSet:
        """Traffic no rule has matched just above ``states[index]``; ``index`` may be ``len(states)``."""
        if index:
            return self.states[index - 1].residual
        return m.TrafficSet.everything(self.bdd) if self.universe is None else self.universe
