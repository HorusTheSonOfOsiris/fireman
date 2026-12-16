"""Test FIREMAN rule classification."""

from ipaddress import IPv4Network

from hypothesis import given, settings

from fireman.bdd import BDD
from fireman.core.compiled import CompiledPolicy, TrafficRule
from fireman.model import Anomaly, Finding, PortEntry, RuleId, TrafficSet
from fireman.model.types import ActionT, DefaultActionT
from tests.strategies import policy_rules


def R(order_id: int) -> RuleId:
    """The id a rule without one gets: its 1-based position."""
    return RuleId(order_id=order_id)


def pos(rule_id: RuleId) -> int:
    """The 1-based position a fallback id carries."""
    assert rule_id.order_id is not None
    return rule_id.order_id


def tcp_from(bdd: BDD, source: str, lo: int = 80, hi: int = 80) -> TrafficSet:
    """TCP traffic from ``source`` to anywhere on ports ``lo``-``hi``."""
    service = PortEntry(protocol=6, ports=(lo, hi))
    return TrafficSet.from_blocks(bdd, [IPv4Network(source)], [IPv4Network("0.0.0.0/0")], [service])


def run(
    bdd: BDD, *rules: tuple[ActionT, TrafficSet], default_action: DefaultActionT = "unknown"
) -> tuple[Finding, ...]:
    """Classify ``rules`` as a policy."""
    return CompiledPolicy(
        bdd=bdd, rules=tuple(TrafficRule(*r) for r in rules), default_action=default_action
    ).classify()


def test_rule_outside_universe_is_empty(bdd: BDD):
    """A rule wholly outside the universe matches nothing that is analysed."""
    inside, outside = tcp_from(bdd, "10.0.0.0/8"), tcp_from(bdd, "192.168.0.0/16")
    rules = (TrafficRule("accept", inside), TrafficRule("accept", outside))
    findings = CompiledPolicy(bdd=bdd, rules=rules, universe=inside, default_action="unknown").classify()
    assert findings == (Finding(rule=R(2), anomaly=Anomaly.EMPTY, related=()),)


def test_masked_rules(bdd: BDD):
    """A rule that never fires is shadowed if earlier rules disagree with it, else redundant."""
    wide, narrow = tcp_from(bdd, "10.0.0.0/8"), tcp_from(bdd, "10.1.0.0/16")
    assert run(bdd, ("accept", wide), ("deny", narrow)) == (
        Finding(rule=R(2), anomaly=Anomaly.SHADOWED, related=(R(1),)),
    )
    assert run(bdd, ("accept", wide), ("accept", narrow)) == (
        Finding(rule=R(2), anomaly=Anomaly.REDUNDANT, related=(R(1),)),
    )


def test_overlap_with_other_action(bdd: BDD):
    """Any overlap with an earlier opposite rule is a correlation; containing it is a generalization too."""
    narrow, wide = tcp_from(bdd, "10.1.0.0/16"), tcp_from(bdd, "10.0.0.0/8")
    all_ports = tcp_from(bdd, "10.1.0.0/16", 0, 65535)
    assert run(bdd, ("deny", narrow), ("accept", wide)) == (
        Finding(rule=R(2), anomaly=Anomaly.GENERALIZATION, related=(R(1),)),
        Finding(rule=R(2), anomaly=Anomaly.CORRELATED, related=(R(1),)),
    )
    assert run(bdd, ("accept", wide), ("deny", all_ports)) == (
        Finding(rule=R(2), anomaly=Anomaly.CORRELATED, related=(R(1),)),
    )


def test_redundant_later(bdd: BDD):
    """A rule later rules would cover is flagged, unless something between them disagrees."""
    narrow, wide = tcp_from(bdd, "10.1.0.0/16"), tcp_from(bdd, "10.0.0.0/8")
    assert run(bdd, ("deny", narrow), default_action="deny") == ()  # the default action never counts
    assert run(bdd, ("deny", narrow), ("deny", wide), default_action="deny") == (
        Finding(rule=R(1), anomaly=Anomaly.REDUNDANT, related=(R(2),)),
    )
    assert run(bdd, ("accept", narrow), ("accept", wide)) == (
        Finding(rule=R(1), anomaly=Anomaly.REDUNDANT, related=(R(2),)),
    )
    assert run(bdd, ("deny", narrow), ("accept", wide), default_action="deny") == (
        Finding(rule=R(2), anomaly=Anomaly.GENERALIZATION, related=(R(1),)),
        Finding(rule=R(2), anomaly=Anomaly.CORRELATED, related=(R(1),)),
    )


def test_empty_rule(bdd: BDD):
    """A rule matching nothing is EMPTY, not redundant, wherever it sits."""
    wide, nothing = tcp_from(bdd, "10.0.0.0/8"), TrafficSet.nothing(bdd)
    assert run(bdd, ("deny", nothing), ("accept", wide), default_action="deny") == (
        Finding(rule=R(1), anomaly=Anomaly.EMPTY, related=()),
    )
    assert run(bdd, ("accept", wide), ("accept", nothing)) == (Finding(rule=R(2), anomaly=Anomaly.EMPTY, related=()),)


def test_clean_policy(bdd: BDD):
    """Disjoint rules before the default action give no findings, and the default action is never classified."""
    a, b = tcp_from(bdd, "10.0.0.0/8"), tcp_from(bdd, "192.168.0.0/16")
    for default in ("accept", "deny", "unknown"):
        assert run(bdd, ("accept", a), ("accept", b), default_action=default) == ()
        assert run(bdd, default_action=default) == ()


def test_accept_default_never_makes_a_rule_redundant(bdd: BDD):
    """With a default ``accept``, neither a closing accept nor a deny is redundant or correlated with it."""
    wide = tcp_from(bdd, "10.0.0.0/8")
    assert run(bdd, ("accept", wide), default_action="accept") == ()
    assert run(bdd, ("deny", wide), default_action="accept") == ()


@settings(max_examples=50, deadline=None)
@given(drawn=policy_rules)
def test_findings_invariants(bdd: BDD, drawn: list):
    """Masked findings match empty ``effective`` sets, and related rules sit on the right side of the rule."""
    rules = tuple(TrafficRule(action, TrafficSet.from_blocks(bdd, *blocks)) for action, blocks in drawn)
    policy = CompiledPolicy(bdd=bdd, rules=rules)
    findings = policy.classify()
    nothing = TrafficSet.nothing(bdd)

    # Redundant with only earlier related rules means it never fires; with later ones, it fires.
    masked = {
        pos(f.rule)
        for f in findings
        if f.anomaly is Anomaly.SHADOWED
        or (f.anomaly is Anomaly.REDUNDANT and all(pos(i) < pos(f.rule) for i in f.related))
    }
    assert masked == {i + 1 for i in range(len(rules)) if policy.states[i].effective == nothing}
    for f in findings:
        index, anomaly, related = pos(f.rule) - 1, f.anomaly, tuple(pos(i) - 1 for i in f.related)
        assert index < len(rules)
        if anomaly is Anomaly.REDUNDANT and policy.states[index].effective != nothing:
            assert related
            assert all(index < i < len(rules) for i in related)  # never the default action
        else:
            assert all(i < index for i in related)


@settings(max_examples=50, deadline=None)
@given(drawn=policy_rules)
def test_gated_overlaps_match_all_pairs(bdd: BDD, drawn: list):
    """Shadowed, correlated and redundant ``related`` lists equal a scan against every earlier rule."""
    rules = tuple(TrafficRule(action, TrafficSet.from_blocks(bdd, *blocks)) for action, blocks in drawn)
    policy = CompiledPolicy(bdd=bdd, rules=rules)
    nothing = TrafficSet.nothing(bdd)
    for index, rule in enumerate(rules):
        overlaps = [i for i, s in enumerate(policy.states[:index]) if rule.traffic & s.effective != nothing]
        same = tuple(R(i + 1) for i in overlaps if rules[i].action == rule.action)
        other = tuple(R(i + 1) for i in overlaps if rules[i].action != rule.action)
        got = {f.anomaly: f.related for f in policy.classify() if f.rule == R(index + 1)}
        if policy.states[index].effective == nothing:
            assert got == ({Anomaly.SHADOWED: other} if other else {Anomaly.REDUNDANT: same})
        else:
            assert got.get(Anomaly.CORRELATED, ()) == other
