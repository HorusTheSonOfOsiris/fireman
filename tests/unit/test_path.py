"""Test requests checked along a path of policies."""

import pytest
from hypothesis import given
from hypothesis import strategies as st

from fireman import ANY, tcp, traffic
from fireman.bdd import BDD
from fireman.core.compiled import TrafficRule
from fireman.core.compiler import CompiledInventory, compile_inventory
from fireman.model import Inventory, PortEntry, RuleId, TrafficSet
from fireman.model.types import ActionT

SSH, WEB = (PortEntry(protocol=6, ports=(port, port)) for port in (22, 443))


def rule(order_id: int, action: str, src: str = ANY, svc: object = ANY) -> dict:
    """Rule dict towards anywhere."""
    return {"order_id": order_id, "action": action, "sources": [src], "destinations": [ANY], "services": [svc]}


def path(bdd: BDD, *policies: tuple[str, list[dict]], **objects: list[dict]) -> CompiledInventory:
    """Firewalls ``f0``, ``f1``..., each with one policy ``p`` of a default action and rules."""
    firewalls = [
        {"name": f"f{i}", "policies": [{"name": "p", "default_action": default, "rules": rules}]}
        for i, (default, rules) in enumerate(policies)
    ]
    return compile_inventory(Inventory.model_validate({"objects": objects, "firewalls": firewalls}), bdd)


def hops(compiled: CompiledInventory) -> list[tuple[str, str]]:
    """Every policy, in order."""
    return list(compiled.policies)


def test_accepted_only_when_every_hop_accepts(bdd: BDD):
    """One hop that blocks part of the request is enough, and only that part is missing."""
    c = path(bdd, ("accept", []), ("deny", [rule(1, "accept", svc=WEB)]))
    request = c.path_request(["f0", "f1"], ["10.0.0.1"], ["10.0.0.2"], [SSH, WEB])
    result = c.path_coverage(hops(c), TrafficRule("accept", request))
    assert not result.covered
    assert result.left == traffic(bdd, ["10.0.0.1/32"], ["10.0.0.2/32"], tcp(22)).rows
    assert [(hop.firewall, hop.policy, hop.coverage.covered) for hop in result.hops] == [
        ("f0", "p", True),
        ("f1", "p", False),
    ]
    web = c.path_request(["f0", "f1"], ["10.0.0.1"], ["10.0.0.2"], [WEB])
    result = c.path_coverage(hops(c), TrafficRule("accept", web))
    assert result.covered
    assert result.left == ()


def test_denied_when_the_hops_block_it_between_them(bdd: BDD):
    """No hop denies the whole request, yet nothing gets through."""
    c = path(bdd, ("accept", [rule(1, "deny", svc=SSH)]), ("accept", [rule(1, "deny", svc=WEB)]))
    request = c.path_request(["f0", "f1"], [ANY], [ANY], [SSH, WEB])
    result = c.path_coverage(hops(c), TrafficRule("deny", request))
    assert result.covered
    assert [hop.coverage.covered for hop in result.hops] == [False, False]
    assert not c.path_coverage(hops(c)[:1], TrafficRule("deny", request)).covered


def test_every_hop_sees_the_whole_request(bdd: BDD):
    """A hop after one that blocks everything still reports its own blocking rule."""
    c = path(bdd, ("deny", []), ("accept", [rule(7, "deny")]))
    result = c.path_coverage(hops(c), TrafficRule("accept", TrafficSet.everything(bdd)))
    assert [hop.coverage.missing[0].rule for hop in result.hops] == [RuleId(), RuleId(order_id=7)]


def test_unknown_default_action_is_neither(bdd: BDD):
    """Traffic a hop leaves undecided is not accepted end to end, nor denied."""
    c = path(bdd, ("accept", []), ("unknown", []))
    for action in ("accept", "deny"):
        assert not c.path_coverage(hops(c), TrafficRule(action, TrafficSet.everything(bdd))).covered


SOURCES = ("10.0.0.1", "10.0.0.2", "10.0.0.3")
PORTS = (22, 443)
drawn_rules = st.lists(
    st.tuples(
        st.sampled_from(["accept", "deny"]),
        st.sampled_from([*SOURCES, "10.0.0.2/31", ANY]),
        st.sampled_from([SSH, ANY]),
    ),
    max_size=4,
)


@given(
    drawn=st.lists(st.tuples(st.sampled_from(["accept", "deny", "unknown"]), drawn_rules), min_size=1, max_size=3),
    action=st.sampled_from(["accept", "deny"]),
)
def test_path_agrees_with_packets(bdd: BDD, drawn: list, action: ActionT):
    """The answer is the one you get by sending every packet through the hops one at a time."""
    c = path(bdd, *((default, [rule(i, *fields) for i, fields in enumerate(rules)]) for default, rules in drawn))

    def decide(default: str, rules: list, src: str, port: int) -> str:
        matches = {src, ANY} | ({"10.0.0.2/31"} if src != "10.0.0.1" else set())
        return next((act for act, of, svc in rules if of in matches and (svc == ANY or port == 22)), default)

    left = TrafficSet.nothing(bdd)
    for src in SOURCES:
        for port in PORTS:
            got = [decide(default, rules, src, port) for default, rules in drawn]
            through = all(g == "accept" for g in got) if action == "accept" else "deny" in got
            if not through:
                left |= traffic(bdd, [f"{src}/32"], [ANY], tcp(port))
    firewalls = [firewall for firewall, _ in hops(c)]
    request = c.path_request(firewalls, SOURCES, [ANY], [SSH, WEB])
    result = c.path_coverage(hops(c), TrafficRule(action, request))
    assert result.left == left.rows
    assert result.covered == left.is_empty
    assert [(h.firewall, h.policy) for h in result.hops] == hops(c)
    assert [h.coverage for h in result.hops] == [
        c.policies[key].coverage(TrafficRule(action, request)) for key in hops(c)
    ]


def test_names_must_mean_the_same_on_every_firewall(bdd: BDD):
    """An override gives a name another meaning, so it is rejected; unknown names say where."""
    lan = {"name": "lan", "values": ["10.0.0.0/8"]}
    own = [{"name": "lan", "values": ["10.9.0.0/16"]}, {"name": "lab", "values": ["10.1.0.0/16"]}]
    app, own_app = ({"name": "app", "entries": [{"protocol": 6, "ports": [port, port]}]} for port in (80, 81))
    data = {
        "objects": {"addresses": [lan, {"name": "dmz", "values": ["192.168.0.0/24"]}], "services": [app]},
        "firewalls": [
            {"name": "a"},
            {"name": "b", "objects": {"addresses": own, "services": [own_app]}},
            {"name": "c"},
        ],
    }
    c = compile_inventory(Inventory.model_validate(data), bdd)
    assert c.path_request(["a", "b", "a"], ["dmz"], [ANY], [WEB]) == c.request("a", ["dmz"], [ANY], [WEB])
    once = c.path_request(iter(["a", "c"]), iter(["lan"]), iter([ANY]), iter(["app"]))
    assert once == c.request("a", ["lan"], [ANY], ["app"])
    with pytest.raises(ValueError) as e:
        c.path_request(["a", "b", "c"], ["lan", "lab", "nope"], ["dmz", "lan"], ["app", "web"])
    assert str(e.value).splitlines() == [
        "sources: 'lan' on 'a' is not the same as on 'b'",
        "sources: unknown address name or invalid address 'lab' on 'a', 'c'",
        "sources: unknown address name or invalid address 'nope'",
        "destinations: 'lan' on 'a' is not the same as on 'b'",
        "services: 'app' on 'a' is not the same as on 'b'",
        "services: unknown service name 'web'",
    ]


def test_bad_paths(bdd: BDD):
    """An empty path or an unknown hop is an error, never an answer."""
    c = path(bdd, ("accept", []))
    everything = TrafficRule("accept", TrafficSet.everything(bdd))
    with pytest.raises(ValueError, match="at least one hop"):
        c.path_coverage([], everything)
    with pytest.raises(ValueError, match="at least one firewall"):
        c.path_request([], [ANY], [ANY], [ANY])
    with pytest.raises(KeyError):
        c.path_coverage([("f0", "p"), ("f0", "nope")], everything)
    with pytest.raises(KeyError):
        c.path_request(["f0", "nope"], [], [], [])
