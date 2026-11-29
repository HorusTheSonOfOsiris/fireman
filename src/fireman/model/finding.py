"""Anomalies FIREMAN finds in a policy."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict

from fireman.model.rule_id import RuleId


class Anomaly(StrEnum):
    """What can be wrong with one rule."""

    SHADOWED = "shadowed"
    """Never fires, and earlier rules give some of its traffic the other action."""
    REDUNDANT = "redundant"
    """Removing it changes nothing. Earlier rules already give its traffic the same action,
    or later explicit rules would without it. ``related`` says which. The implicit deny never
    makes a rule redundant, so explicit deny rules before it are not flagged. A rule that
    matches nothing is ``EMPTY`` instead."""
    CORRELATED = "correlated"
    """Overlaps an earlier rule with the other action."""
    GENERALIZATION = "generalization"
    """Wholly contains an earlier rule with the other action; always correlated too."""
    EMPTY = "empty"
    """Matches no traffic, e.g. a group whose exclude covers its include. Its only finding."""


class Finding(BaseModel):
    """One anomaly of one rule.

    Attributes:
        rule: The rule.
        anomaly: What is wrong.
        related: The rules involved; never the implicit deny.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    rule: RuleId
    anomaly: Anomaly
    related: tuple[RuleId, ...]
