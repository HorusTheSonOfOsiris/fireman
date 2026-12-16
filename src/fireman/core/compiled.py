"""A policy compiled into BDD sets, plus its rule walk."""

from __future__ import annotations

from dataclasses import InitVar, field
from typing import NamedTuple, assert_never

from pydantic import ConfigDict
from pydantic.dataclasses import dataclass

from fireman import model as m
from fireman.bdd import BDD
from fireman.core.classify import ClassifyMixin
from fireman.core.placement import PlacementMixin
from fireman.model.types import ActionT, DefaultActionT


class TrafficRule(NamedTuple):
    """One policy rule as the compiled policy sees it.

    Attributes:
        action: What the rule does with matching traffic.
        traffic: Traffic the rule matches.
        id: How reports name it; without one the rule's 1-based position stands in as ``order_id``.
        negated: A source, destination or service list is negated, so the rule can't be widened.
    """

    action: ActionT
    traffic: m.TrafficSet
    id: m.RuleId | None = None
    negated: bool = False


@dataclass(config=ConfigDict(arbitrary_types_allowed=True, extra="forbid"), frozen=True)
class State:
    """Traffic totals after one rule.

    Attributes:
        accept: Traffic accepted so far.
        deny: Traffic denied so far.
        effective: Traffic this rule decided.
        residual: Traffic no rule has matched yet.
        rule: The rule itself.
        id: How reports name the rule: its own ``id``, else its 1-based position.
    """

    accept: m.TrafficSet
    deny: m.TrafficSet
    effective: m.TrafficSet
    residual: m.TrafficSet
    rule: TrafficRule
    id: m.RuleId


@dataclass(config=ConfigDict(arbitrary_types_allowed=True, extra="forbid"), frozen=True)
class CompiledPolicy(ClassifyMixin, PlacementMixin):
    """Walks a policy's rules in order, built in one BDD manager.

    Attributes:
        bdd: Manager every rule's traffic set comes from.
        rules: Rules in policy order. Init only: :attr:`states` keeps each one.
        universe: Traffic to consider; ``None`` means all traffic.
        default_action: What happens to traffic no rule matches. ``accept`` and ``deny`` get
            their own :class:`State` at the end of :attr:`states`; ``unknown`` leaves it undecided.
        states: The running totals after each rule, walked once at init.
    """

    bdd: BDD
    rules: InitVar[tuple[TrafficRule, ...]]
    universe: m.TrafficSet | None = None
    default_action: DefaultActionT = "deny"
    states: tuple[State, ...] = field(init=False)

    def __post_init__(self, rules: tuple[TrafficRule, ...]) -> None:
        """Walk the rules into :attr:`states`."""
        object.__setattr__(self, "states", self._walk(rules))

    def _walk(self, rules: tuple[TrafficRule, ...]) -> tuple[State, ...]:
        """Walk ``rules`` in order and record the running totals after each one."""
        residual = m.TrafficSet.everything(self.bdd) if self.universe is None else self.universe
        accept = deny = m.TrafficSet.nothing(self.bdd)
        states: list[State] = []
        if self.default_action != "unknown":
            rules += (TrafficRule(self.default_action, m.TrafficSet.everything(self.bdd), id=m.RuleId()),)

        for position, rule in enumerate(rules, 1):
            effective = residual & rule.traffic
            match rule.action:
                case "accept":
                    accept |= effective
                case "deny":
                    deny |= effective
                case _:
                    assert_never(rule.action)
            residual -= effective
            rule_id = rule.id if rule.id is not None else m.RuleId(order_id=position)
            states.append(
                State(accept=accept, deny=deny, effective=effective, residual=residual, rule=rule, id=rule_id)
            )

        return tuple(states)

    def is_covered(self, rule: TrafficRule) -> bool:
        """Whether the policy already gives all of ``rule``'s traffic the same action.

        Checked against the last state, so ``rule`` need not be in the policy:
        it answers "is this already allowed (or blocked)?". Traffic no rule
        decides, possible when :attr:`default_action` is ``unknown``, is not covered. Traffic
        outside :attr:`universe` is ignored.

        Args:
            rule: Rule to check, built in :attr:`bdd`.

        Returns:
            True if every packet of ``traffic`` already gets ``action``.
        """
        action, traffic = rule.action, rule.traffic & self._residual_before(0)
        if not self.states:
            return traffic.is_empty
        final = self.states[-1]
        decided = final.accept if action == "accept" else final.deny
        return (traffic - decided).is_empty
