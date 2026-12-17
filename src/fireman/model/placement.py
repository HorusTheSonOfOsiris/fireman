"""Where a request stands in a policy, and how to give it its action."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from fireman.bdd import FormattedTraffic
from fireman.model.rule_id import RuleId
from fireman.model.types import ActionT

_FROZEN = ConfigDict(frozen=True, extra="forbid")


class Insert(BaseModel):
    """Add a new rule for the request.

    Any spot from right after rule ``after`` to right before rule ``before`` has
    the same effect.

    Attributes:
        kind: Always ``"insert"``.
        after: Earliest spot, right after this rule; ``None`` is the top.
        before: Latest spot, right before this rule; ``None`` is the end.
        overrides: Rules that lose traffic to the new rule.
        left: Part of the request that still won't get the action.
    """

    model_config = _FROZEN

    kind: Literal["insert"] = "insert"
    after: RuleId | None
    before: RuleId | None
    overrides: tuple[RuleId, ...]
    left: tuple[FormattedTraffic, ...]


class Widen(BaseModel):
    """Add the request's values to an existing rule's fields.

    Only offered when that adds no traffic beyond the request.

    Attributes:
        kind: Always ``"widen"``.
        rule: Rule to widen.
        overrides: Rules that lose traffic to the widened rule.
        left: Part of the request that still won't get the action.
    """

    model_config = _FROZEN

    kind: Literal["widen"] = "widen"
    rule: RuleId
    overrides: tuple[RuleId, ...]
    left: tuple[FormattedTraffic, ...]


type OptionT = Annotated[Insert | Widen, Field(discriminator="kind")]
"""One way to give a request its action."""


class Decision(BaseModel):
    """Part of the request and the rule that decides it.

    Attributes:
        rule: Deciding rule, the default action (``RuleId()``) included; ``None``
            when no rule matches and the default action is unknown.
        traffic: That part of the request.
    """

    model_config = _FROZEN

    rule: RuleId | None
    traffic: tuple[FormattedTraffic, ...]


class Placement(BaseModel):
    """Where a request stands and how to make the policy give it the action.

    Attributes:
        action: Action the request wants.
        granted: Parts of the request that already get it, by deciding rule.
        missing: Parts that don't yet, by deciding rule, in policy order.
        options: Ways to change that, best first: whole request granted, then
            fewest overrides, then widening before inserting, then policy order.
            Empty when nothing is missing.
    """

    model_config = _FROZEN

    action: ActionT
    granted: tuple[Decision, ...]
    missing: tuple[Decision, ...]
    options: tuple[OptionT, ...]


class Coverage(BaseModel):
    """Whether a policy already gives a request its action, and who decides what.

    Attributes:
        action: Action the request wants.
        covered: Every part of the request already gets it.
        granted: Parts that get it, by deciding rule.
        missing: Parts that don't, by deciding rule (``None`` when undecided).
    """

    model_config = _FROZEN

    action: ActionT
    covered: bool
    granted: tuple[Decision, ...]
    missing: tuple[Decision, ...]


class Hop(BaseModel):
    """One policy on a path, checked against the whole request.

    Attributes:
        firewall: Firewall the policy belongs to.
        policy: Policy name.
        coverage: What this policy alone does with the request.
    """

    model_config = _FROZEN

    firewall: str
    policy: str
    coverage: Coverage


class PathCoverage(BaseModel):
    """Whether a path of policies gives a request its action end to end.

    Traffic is accepted end to end when every hop accepts it, and denied when at least one hop denies it.

    Attributes:
        action: Action the request wants.
        covered: Every part of the request gets it end to end.
        hops: Each policy in path order.
        left: Part of the request that doesn't get it.
    """

    model_config = _FROZEN

    action: ActionT
    covered: bool
    hops: tuple[Hop, ...]
    left: tuple[FormattedTraffic, ...]
