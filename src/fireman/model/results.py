"""What the commands report: findings per policy and checked requests."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict

from fireman.model.finding import Finding
from fireman.model.placement import Coverage, PathCoverage, Placement


class PolicyFindings(BaseModel):
    """The findings of one policy.

    Attributes:
        firewall: Firewall the policy belongs to.
        policy: Policy name.
        findings: Its findings, in rule order.
        cached: Whether they were read from the findings store instead of computed.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    firewall: str
    policy: str
    findings: tuple[Finding, ...]
    cached: bool = False


class Classification(BaseModel):
    """What ``Pipeline.classify`` found, and which firewalls it took from the cache.

    Attributes:
        policies: Findings per policy, in inventory order.
        cached: Names of the firewalls read from the store, in inventory order; a firewall
            without policies counts too.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    policies: tuple[PolicyFindings, ...]
    cached: tuple[str, ...]


class PlacedRequest(BaseModel):
    """One request and where it stands in the policy.

    Attributes:
        name: The request's name; ``None`` if it has none.
        placement: What is granted, what is missing and the options.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str | None
    placement: Placement


class CoveredRequest(BaseModel):
    """One request and whether the policy already gives it its action.

    Attributes:
        name: The request's name; ``None`` if it has none.
        coverage: Whether it is covered, and which rules decide each part.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str | None
    coverage: Coverage


class CoveredPath(BaseModel):
    """One request and whether a path of policies gives it its action end to end.

    Attributes:
        name: The request's name; ``None`` if it has none.
        coverage: Whether it is covered end to end, and what each hop does with it.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str | None
    coverage: PathCoverage
