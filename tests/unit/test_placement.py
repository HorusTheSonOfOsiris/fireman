"""Test finding where a request fits in a policy."""

import pytest

from fireman import ANY, tcp, traffic
from fireman.bdd import BDD
from fireman.core.compiled import CompiledPolicy, TrafficRule
from fireman.model import Decision, Insert, RuleId, TrafficSet, Widen
from fireman.model.types import ActionT, DefaultActionT


def R(order_id: int | None = None) -> RuleId:
    """The id a rule without one gets: its 1-based position."""
    return RuleId(order_id=order_id)


def http(bdd: BDD, source: str, port: int = 80) -> TrafficRule:
    """Accept TCP ``port`` from ``source`` to anywhere."""
    return TrafficRule("accept", traffic(bdd, [source], [ANY], tcp(port)))


def test_already_granted(bdd: BDD):
    """Nothing missing means no options, and the granting rule is named."""
    request = http(bdd, "10.1.0.0/16")
    placement = CompiledPolicy(bdd=bdd, rules=(http(bdd, "10.0.0.0/8"),)).place(request)
    assert placement.granted == (Decision(rule=R(1), traffic=request.traffic.rows),)
    assert placement.missing == ()
    assert placement.options == ()


def test_options_ranked(bdd: BDD):
    """Full grants rank first, then widen before insert; a widen that adds other traffic is dropped."""
    blocked = TrafficRule("deny", traffic(bdd, ["10.1.0.0/16"], [ANY], tcp(80)))
    rules = (blocked, http(bdd, "192.168.0.0/16"), http(bdd, "172.16.0.0/12", 443))
    request = http(bdd, "10.0.0.0/8")
    placement = CompiledPolicy(bdd=bdd, rules=rules).place(request)

    left = blocked.traffic.rows  # rule 1 keeps its part unless overridden
    assert placement.granted == ()
    assert placement.missing == (
        Decision(rule=R(1), traffic=left),
        Decision(rule=R(), traffic=(request.traffic - blocked.traffic).rows),  # the default action
    )
    assert placement.options == (
        Insert(after=None, before=R(1), overrides=(R(1),), left=()),
        Widen(rule=R(2), overrides=(), left=left),
        Insert(after=R(1), before=None, overrides=(), left=left),  # None is the end
    )


def test_no_option_that_claims_only_granted_traffic(bdd: BDD):
    """A band whose claims are all granted already is skipped: inserting there changes nothing."""
    denied, allowed = http(bdd, "10.0.0.0/24"), http(bdd, "10.0.1.0/24")
    rules = (TrafficRule("deny", denied.traffic), allowed)
    placement = CompiledPolicy(bdd=bdd, rules=rules).place(TrafficRule("accept", denied.traffic | allowed.traffic))
    assert placement.options == (Insert(after=None, before=R(1), overrides=(R(1),), left=()),)


def test_no_widen_that_claims_only_granted_traffic(bdd: BDD):
    """Widening rule 2 would only take what rule 3 grants anyway (rule 1 keeps the rest), so it is not offered."""
    denied, allowed = http(bdd, "10.0.1.0/24"), http(bdd, "10.0.2.0/23")
    rules = (TrafficRule("deny", denied.traffic), http(bdd, "10.0.0.0/24"), allowed)
    placement = CompiledPolicy(bdd=bdd, rules=rules).place(TrafficRule("accept", denied.traffic | allowed.traffic))
    assert placement.options == (Insert(after=None, before=R(1), overrides=(R(1),), left=()),)


def test_no_widen_of_empty_rule(bdd: BDD):
    """A rule matching nothing is never widened: its real fields would be lost."""
    placement = CompiledPolicy(bdd=bdd, rules=(TrafficRule("accept", TrafficSet.nothing(bdd)),)).place(
        http(bdd, "10.0.0.0/8")
    )
    assert placement.options == (Insert(after=None, before=None, overrides=(), left=()),)


def test_no_widen_of_negated_rule(bdd: BDD):
    """A negated list can't take values by adding them, so such a rule is never widened; a plain one is."""
    request = http(bdd, "10.1.0.0/16")
    other = traffic(bdd, ["10.2.0.0/16"], [ANY], tcp(80))
    negated = CompiledPolicy(bdd=bdd, rules=(TrafficRule("accept", other, negated=True),)).place(request)
    plain = CompiledPolicy(bdd=bdd, rules=(TrafficRule("accept", other),)).place(request)
    assert not any(isinstance(o, Widen) for o in negated.options)
    assert any(isinstance(o, Widen) for o in plain.options)


def test_widen_with_source_ports(bdd: BDD):
    """A widen adds the request's entry, source ports and all, without opening them to the rule's other ports."""
    rule = http(bdd, "10.0.0.0/8")
    request = TrafficRule("accept", traffic(bdd, ["10.0.0.0/8"], [ANY], tcp(443, source_ports=(1024, 65535))))
    placement = CompiledPolicy(bdd=bdd, rules=(rule,)).place(request)
    assert Widen(rule=R(1), overrides=(), left=()) in placement.options
    widened = rule.traffic.widen(request.traffic)
    assert widened == rule.traffic | request.traffic


def test_undecided_traffic_with_unknown_default_action(bdd: BDD):
    """With an unknown default action, undecided traffic has no deciding rule and still gets a band at the end."""
    request = http(bdd, "10.0.0.0/8")
    placement = CompiledPolicy(bdd=bdd, rules=(), default_action="unknown").place(request)
    assert placement.missing == (Decision(rule=None, traffic=request.traffic.rows),)
    assert placement.options == (Insert(after=None, before=None, overrides=(), left=()),)


@pytest.mark.parametrize("limited", [False, True])
@pytest.mark.parametrize("default_action", ["accept", "deny", "unknown"])
@pytest.mark.parametrize("action", ["accept", "deny"])
def test_coverage_agrees_with_is_covered(bdd: BDD, action: ActionT, default_action: DefaultActionT, limited: bool):
    """``covered`` matches ``is_covered``, with or without a universe; undecided traffic is missing under rule None."""
    universe = traffic(bdd, ["10.0.0.0/8"], [ANY], ANY) if limited else None
    policy = CompiledPolicy(bdd=bdd, rules=(http(bdd, "10.0.0.0/8"),), universe=universe, default_action=default_action)
    for source in ("10.1.0.0/16", "10.0.0.0/7", "192.168.0.0/16"):
        request = TrafficRule(action, traffic(bdd, [source], [ANY], tcp(80)))
        coverage = policy.coverage(request)
        assert coverage.covered == policy.is_covered(request)
        assert coverage.missing == policy.place(request).missing
    undecided = policy.coverage(TrafficRule("accept", traffic(bdd, ["192.168.0.0/16"], [ANY], tcp(80))))
    if not limited:
        expected = {"accept": [], "deny": [R()], "unknown": [None]}[default_action]
        assert [d.rule for d in undecided.missing] == expected


def test_is_covered_ignores_traffic_outside_universe(bdd: BDD):
    """Only the part inside the universe counts, also for a policy with no rules."""
    universe = traffic(bdd, ["10.0.0.0/8"], [ANY], ANY)
    outside = http(bdd, "192.0.2.0/24", 22)
    inside = http(bdd, "10.0.0.0/8", 22)
    policy = CompiledPolicy(bdd=bdd, rules=(http(bdd, "10.0.0.0/8", 22),), universe=universe)
    assert policy.is_covered(outside)
    assert policy.is_covered(TrafficRule("deny", outside.traffic))
    empty = CompiledPolicy(bdd=bdd, rules=(), universe=universe, default_action="unknown")
    assert empty.is_covered(outside)
    assert not empty.is_covered(inside)
