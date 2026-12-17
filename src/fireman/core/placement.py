"""Find where a request fits in a policy: a new rule, or a wider existing one."""

from __future__ import annotations

from typing import TYPE_CHECKING

import structlog

from fireman import model as m
from fireman.core.base import PolicyBase
from fireman.model.types import ActionT

if TYPE_CHECKING:
    from fireman.core.compiled import TrafficRule

logger = structlog.get_logger()


class PlacementMixin(PolicyBase):
    """Adds request placement to :class:`~fireman.core.compiled.CompiledPolicy`."""

    def coverage(self, rule: TrafficRule) -> m.Coverage:
        """Check whether the policy already gives ``rule``'s traffic its action.

        Like :meth:`place` without the options, so it is cheap.

        Args:
            rule: The request, built in :attr:`bdd`; need not be in the policy.

        Returns:
            Whether it is covered, and which rules decide each part.
        """
        granted, blocked = self._decisions(rule.action, rule.traffic & self._residual_before(0))
        return m.Coverage(action=rule.action, covered=not blocked, granted=granted, missing=blocked)

    def place(self, rule: TrafficRule) -> m.Placement:
        """Find how to give ``rule``'s traffic its action.

        Args:
            rule: The request, built in :attr:`bdd`; need not be in the policy.

        Returns:
            What is already granted, what is missing, and the options.
        """
        want, request = rule.action, rule.traffic & self._residual_before(0)
        missing = request - self.decided(want)
        options: list[tuple[int, m.OptionT]] = []
        if not missing.is_empty:
            options = [*self._inserts(want, request, missing), *self._widens(want, rule.traffic, missing)]
            options.sort(key=_rank)
        granted, blocked = self._decisions(want, request)
        logger.info(
            "placed",
            action=want,
            covered=not blocked,
            granted=len(granted),
            missing=len(blocked),
            options=len(options),
        )
        return m.Placement(action=want, granted=granted, missing=blocked, options=tuple(o for _, o in options))

    def _decisions(self, want: ActionT, request: m.TrafficSet) -> tuple[tuple[m.Decision, ...], tuple[m.Decision, ...]]:
        """Split ``request`` by deciding rule: those giving ``want``, then the rest and any undecided part."""
        granted: list[m.Decision] = []
        blocked: list[m.Decision] = []
        for index, state in enumerate(self.states):
            part = request & state.effective
            if not part.is_empty:
                (granted if state.rule.action == want else blocked).append(
                    m.Decision(rule=self._id(index), traffic=part.rows)
                )
        undecided = request & self._residual_before(len(self.states))
        if not undecided.is_empty:
            blocked.append(m.Decision(rule=None, traffic=undecided.rows))
        return tuple(granted), tuple(blocked)

    def decided(self, want: ActionT) -> m.TrafficSet:
        """All traffic the policy gives one action, its default action included.

        Args:
            want: The action.

        Returns:
            The traffic that ends up with ``want``.
        """
        if not self.states:
            return m.TrafficSet.nothing(self.bdd)
        return self.states[-1].accept if want == "accept" else self.states[-1].deny

    def _inserts(self, want: ActionT, request: m.TrafficSet, missing: m.TrafficSet) -> list[tuple[int, m.OptionT]]:
        """One insert per band of spots that share an effect.

        Spots between two rules that decide part of the request all see the
        same undecided traffic, so each such rule closes one band. Bands that
        claim nothing missing change nothing and are left out. Each option
        comes with its position, which only the ranking uses.
        """
        bounds = [i for i, state in enumerate(self.states) if not (request & state.effective).is_empty]
        # Traffic left undecided (default action unknown) closes a last band at the end.
        if not (request & self._residual_before(len(self.states))).is_empty:
            bounds.append(len(self.states))
        out: list[tuple[int, m.OptionT]] = []
        previous = -1
        for bound in bounds:
            claims = request & self._residual_before(bound)
            if (missing & claims).is_empty:
                break  # claims only shrink, so no later band claims anything missing either
            insert = m.Insert(
                after=self._id(previous) if previous >= 0 else None,
                before=self._id(bound) if bound < len(self._explicit) else None,
                overrides=self._overrides(want, claims, bound),
                left=(missing - claims).rows,
            )
            out.append((previous + 1, insert))
            previous = bound
        return out

    def _widens(self, want: ActionT, request: m.TrafficSet, missing: m.TrafficSet) -> list[tuple[int, m.OptionT]]:
        """Rules with the same action that can take the request without adding anything else.

        Empty and negated rules are skipped (their sets don't reflect their fields, and
        a negated list only grows by dropping values), and so is a widen that would claim
        nothing missing.
        """
        out: list[tuple[int, m.OptionT]] = []
        for index, state in enumerate(self._explicit):
            traffic = state.rule.traffic
            if state.rule.action != want or state.rule.negated or traffic.is_empty:
                continue
            added = traffic.widen(request) - traffic
            claims = added & self._residual_before(index)
            if not (added - request).is_empty or (missing & claims).is_empty:
                continue
            widen = m.Widen(
                rule=self._id(index), overrides=self._overrides(want, claims, index), left=(missing - claims).rows
            )
            out.append((index + 1, widen))
        return out

    def _overrides(self, want: ActionT, claims: m.TrafficSet, start: int) -> tuple[m.RuleId, ...]:
        """Explicit rules from ``start`` on that lose part of ``claims`` to the other action."""
        return tuple(
            self._id(index)
            for index in range(start, len(self._explicit))
            if self.states[index].rule.action != want and not (self.states[index].effective & claims).is_empty
        )


def _rank(entry: tuple[int, m.OptionT]) -> tuple[bool, int, bool, int]:
    """Sort key: whole request first, then fewest overrides, widen before insert, then policy order."""
    position, option = entry
    return (bool(option.left), len(option.overrides), isinstance(option, m.Insert), position)
