"""Test the compiled policy's rule walk."""

from ipaddress import IPv4Network

from hypothesis import given, settings
from hypothesis import strategies as st

from fireman.bdd import BDD
from fireman.core.compiled import CompiledPolicy, TrafficRule
from fireman.model import PortEntry, RuleId, TrafficSet
from tests.strategies import policy_rules, traffic_blocks

SLOW = settings(max_examples=50, deadline=None)
HTTP = PortEntry(protocol=6, ports=(80, 80))


def http_from(bdd: BDD, source: str) -> TrafficSet:
    """HTTP traffic from ``source`` to anywhere."""
    return TrafficSet.from_blocks(bdd, [IPv4Network(source)], [IPv4Network("0.0.0.0/0")], [HTTP])


@SLOW
@given(drawn=policy_rules, universe_blocks=st.none() | traffic_blocks(), implicit_deny=st.booleans())
def test_walk_invariants(bdd: BDD, drawn: list, universe_blocks: tuple | None, implicit_deny: bool):
    """Accept, deny and residual partition the universe, and each rule only takes what is still left."""
    rules = tuple(TrafficRule(action, TrafficSet.from_blocks(bdd, *blocks)) for action, blocks in drawn)
    universe = TrafficSet.everything(bdd) if universe_blocks is None else TrafficSet.from_blocks(bdd, *universe_blocks)
    empty = TrafficSet.nothing(bdd)

    # Pass None when no universe was drawn, so the default is tested too.
    policy = CompiledPolicy(
        bdd=bdd, rules=rules, universe=None if universe_blocks is None else universe, implicit_deny=implicit_deny
    )
    states = policy.states
    if implicit_deny:
        rules += (TrafficRule("deny", TrafficSet.everything(bdd)),)
        assert states[-1].residual == empty

    assert len(states) == len(rules)
    previous = universe
    for state, (action, traffic, *_) in zip(states, rules, strict=True):
        assert state.rule[:2] == (action, traffic)
        assert state.accept | state.deny | state.residual == universe
        assert state.accept & state.deny == empty
        assert state.accept & state.residual == empty
        assert state.deny & state.residual == empty
        assert state.effective - traffic == empty
        assert state.effective - previous == empty
        assert state.effective - (state.accept if action == "accept" else state.deny) == empty
        previous = state.residual


def test_shadowed_rule_then_deny_all(bdd: BDD):
    """A narrower rule after a wider one takes nothing; a final deny-all empties the residual."""
    wide, narrow = http_from(bdd, "10.0.0.0/8"), http_from(bdd, "10.1.0.0/16")
    everything = TrafficSet.everything(bdd)

    policy = CompiledPolicy(
        bdd=bdd,
        rules=(TrafficRule("accept", wide), TrafficRule("deny", narrow), TrafficRule("deny", everything)),
        implicit_deny=False,
    )
    first, second, last = policy.states
    assert first.effective == wide
    assert first.accept == wide
    assert second.effective == TrafficSet.nothing(bdd)
    assert last.effective == everything - wide
    assert last.deny == everything - wide
    assert last.residual == TrafficSet.nothing(bdd)


def test_implicit_deny_takes_the_rest(bdd: BDD):
    """The implicit deny is a last deny-all state that takes whatever is left."""
    wide = http_from(bdd, "10.0.0.0/8")
    everything = TrafficSet.everything(bdd)

    first, last = CompiledPolicy(bdd=bdd, rules=(TrafficRule("accept", wide),)).states
    assert first.residual == everything - wide
    assert last.rule == TrafficRule("deny", everything, id=RuleId())
    assert last.deny == everything - wide
    assert last.residual == TrafficSet.nothing(bdd)


def test_no_rules(bdd: BDD):
    """No rules give no states, or just the implicit deny."""
    assert CompiledPolicy(bdd=bdd, rules=(), implicit_deny=False).states == ()
    (only,) = CompiledPolicy(bdd=bdd, rules=()).states
    assert only.deny == TrafficSet.everything(bdd)


def test_is_covered(bdd: BDD):
    """A rule is covered when the final state already gives all its traffic that action."""
    wide, narrow = http_from(bdd, "10.0.0.0/8"), http_from(bdd, "10.1.0.0/16")
    other = http_from(bdd, "192.168.0.0/16")
    policy = CompiledPolicy(bdd=bdd, rules=(TrafficRule("accept", wide),))

    assert policy.is_covered(TrafficRule("accept", narrow))
    assert not policy.is_covered(TrafficRule("deny", narrow))
    assert not policy.is_covered(TrafficRule("accept", wide | other))
    assert policy.is_covered(TrafficRule("deny", other))  # implicit deny
    assert not CompiledPolicy(bdd=bdd, rules=(TrafficRule("accept", wide),), implicit_deny=False).is_covered(
        TrafficRule("deny", other)
    )
    assert not CompiledPolicy(bdd=bdd, rules=(), implicit_deny=False).is_covered(TrafficRule("accept", narrow))


def test_rule_without_id_gets_its_position(bdd: BDD):
    """A hand-built rule is called by its 1-based position in its state, as findings and placements do."""
    named = RuleId(order_id=10, name="web")
    rules = (
        TrafficRule("accept", http_from(bdd, "10.0.0.0/8"), id=named),
        TrafficRule("accept", http_from(bdd, "10.1.0.0/16")),
    )
    policy = CompiledPolicy(bdd=bdd, rules=rules)

    assert [state.id for state in policy.states] == [named, RuleId(order_id=2), RuleId()]
    assert policy.classify()[0].rule == RuleId(order_id=2)
