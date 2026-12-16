import copy
from typing import Any

import pytest
from pydantic import ValidationError

from fireman.bdd import BDD
from fireman.core.compiler import compile_inventory
from fireman.model import Inventory, Objects
from fireman.util.validators import ANY, MAX_GROUP_DEPTH, acyclic_validator


def _rule(order_id: int = 0, name: str | None = "r", **changes: object) -> dict:
    return {
        "order_id": order_id,
        "name": name,
        "action": "accept",
        "sources": ["lan"],
        "destinations": ["web"],
        "services": ["https"],
        **changes,
    }


VALID: dict[str, Any] = {
    "objects": {
        "addresses": [{"name": "web", "values": ["10.0.0.0/24"]}],
        "services": [{"name": "https", "entries": [{"protocol": 6, "ports": [443, 443]}]}],
        "groups": [{"kind": "address", "name": "lan", "include": ["web"]}],
    },
    "firewalls": [
        {
            "name": "edge",
            "objects": {"addresses": [{"name": "web", "values": ["10.9.0.0/24"]}]},
            "policies": [
                {"name": "inbound", "rules": [_rule()]},
                {"name": "outbound", "rules": [_rule()]},
            ],
        },
    ],
}


def _inventory(**changes: object) -> dict:
    return {**copy.deepcopy(VALID), **changes}


def _edge(**changes: object) -> list[dict]:
    return [{**copy.deepcopy(VALID["firewalls"][0]), **changes}]


def _group(name: str, *include: str, kind: str = "address") -> dict:
    return {"kind": kind, "name": name, "include": list(include)}


def test_valid_inventory():
    inventory = Inventory.model_validate(VALID)
    assert [p.name for p in inventory.firewalls[0].policies] == ["inbound", "outbound"]
    assert Inventory().firewalls == ()


def test_kinds_cached_read_only_and_equality_unaffected():
    o, same = Objects.model_validate(VALID["objects"]), Objects.model_validate(VALID["objects"])
    assert o.kinds is o.kinds
    assert o.kinds == {"web": "address", "https": "service", "lan": "address"}
    with pytest.raises(TypeError):
        o.kinds["x"] = "address"  # ty: ignore[invalid-assignment]
    assert o == same
    assert hash(o) == hash(same)


def test_firewall_name_wins_over_global():
    # "mine" is only defined by the firewall.
    objects = {"addresses": [{"name": "mine", "values": ["10.1.0.0/24"]}]}
    rule = _rule(sources=["mine"])
    Inventory.model_validate(_inventory(firewalls=_edge(objects=objects, policies=[{"name": "p", "rules": [rule]}])))


def test_global_group_ignores_firewall_names():
    objects = {"addresses": [{"name": "mine", "values": ["10.1.0.0/24"]}]}
    data = _inventory(firewalls=_edge(objects=objects))
    data["objects"]["groups"].append(_group("g", "mine"))
    with pytest.raises(ValidationError, match="global address group 'g' include: unknown address name 'mine'"):
        Inventory.model_validate(data)


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        (
            {"firewalls": _edge(objects={"services": [{"name": "web", "entries": [{"protocol": 47}]}]})},
            "firewall 'edge' overrides 'web' \\(address\\) with service",
        ),
        ({"firewalls": [*_edge(), *_edge()]}, "duplicate firewall name 'edge'"),
        (
            {"firewalls": _edge(policies=[{"name": "p"}, {"name": "p"}])},
            "duplicate policy name 'p'",
        ),
        (
            {"objects": {"addresses": [{"name": "a", "values": ["10.0.0.1"]}], "groups": [_group("a", "a2")]}},
            "duplicate name 'a'",
        ),
        ({"objects": {"addresses": [{"name": ANY, "values": ["10.0.0.1"]}]}}, "name 'any' is reserved"),
        ({"firewalls": _edge(name="global")}, "firewall name 'global' is reserved"),
        (
            {"firewalls": _edge(policies=[{"name": "inbound", "rules": [_rule(sources=["nope"])]}])},
            "firewall 'edge' policy 'inbound' rule 'r' \\(order_id 0\\) sources: "
            "unknown address name or invalid address 'nope'",
        ),
        (
            {"firewalls": _edge(policies=[{"name": "inbound", "rules": [_rule(30, None, sources=["nope"])]}])},
            "firewall 'edge' policy 'inbound' rule \\(order_id 30\\) sources: "
            "unknown address name or invalid address 'nope'",
        ),
        (
            {"firewalls": _edge(policies=[{"name": "inbound", "rules": [_rule(services=["web"])]}])},
            "rule 'r' \\(order_id 0\\) services: 'web' is address, expected service",
        ),
        (
            {"firewalls": _edge(objects={"groups": [_group("g", "nothere", kind="service")]})},
            "firewall 'edge' service group 'g' include: unknown service name 'nothere'",
        ),
        (
            {"objects": {**VALID["objects"], "groups": [_group("g", "web"), _group("s", "web", kind="service")]}},
            "global service group 's' include: 'web' is address, expected service",
        ),
    ],
)
def test_inventory_problem(changes, message):
    with pytest.raises(ValidationError, match=message):
        Inventory.model_validate(_inventory(**changes))


def test_duplicate_names_inside_objects():
    with pytest.raises(ValidationError, match="duplicate name 'x'"):
        Objects.model_validate(
            {
                "addresses": [{"name": "x", "values": ["10.0.0.1"]}],
                "services": [{"name": "x", "entries": [{"protocol": 47}]}],
            }
        )


def test_global_cycle():
    groups = [_group("a", "b"), {**_group("b", "web"), "exclude": ["a"]}]
    data = _inventory(objects={**VALID["objects"], "groups": groups})
    with pytest.raises(ValidationError, match="global group cycle: a -> b -> a"):
        Inventory.model_validate(data)


def test_firewall_cycle():
    groups = [_group("a", "b"), _group("b", "a")]
    data = _inventory(firewalls=_edge(objects={"groups": groups}))
    with pytest.raises(ValidationError, match="firewall 'edge' group cycle: a -> b -> a"):
        Inventory.model_validate(data)


def test_firewall_group_pointing_at_global_is_not_a_cycle():
    # Firewall group "lan" overrides the global "lan"; the global one cannot point back.
    data = _inventory(firewalls=_edge(objects={"groups": [_group("lan", "web")]}))
    Inventory.model_validate(data)


def test_all_problems_reported_together():
    data = _inventory(
        firewalls=[
            *_edge(policies=[{"name": "p", "rules": [_rule(sources=["nope"], services=["web"])]}]),
            *_edge(),
        ],
    )
    data["objects"]["groups"].append(_group("g", "ghost"))
    with pytest.raises(ValidationError) as info:
        Inventory.model_validate(data)
    message = str(info.value)
    for part in [
        "duplicate firewall name 'edge'",
        "global address group 'g' include: unknown address name 'ghost'",
        "sources: unknown address name or invalid address 'nope'",
        "services: 'web' is address, expected service",
    ]:
        assert part in message


def test_acyclic_ok():
    acyclic_validator({"a": ["b", "c"], "b": ["c"], "c": []})
    acyclic_validator({"a": ["leaf", "other"]})
    acyclic_validator({})


@pytest.mark.parametrize(
    ("graph", "path"),
    [
        ({"a": ["b"], "b": ["a"]}, "a -> b -> a"),
        ({"a": ["b"], "b": ["c"], "c": ["a"]}, "a -> b -> c -> a"),
        ({"x": ["y"], "y": ["z"], "z": ["y"]}, "y -> z -> y"),
    ],
)
def test_acyclic_cycle(graph, path):
    with pytest.raises(ValueError, match=f"group cycle: {path}"):
        acyclic_validator(graph)


def _chain(depth: int, prefix: str = "g", leaf: str = "web") -> list[dict]:
    """Groups ``g0 -> g1 -> ... -> g{depth-1} -> leaf``."""
    names = [f"{prefix}{i}" for i in range(depth)]
    return [_group(name, child) for name, child in zip(names, [*names[1:], leaf], strict=True)]


def test_nesting_at_the_limit_validates_and_compiles(bdd: BDD):
    # A firewall chain ending in a global chain nests twice the limit, which still compiles.
    groups = [*VALID["objects"]["groups"], *_chain(MAX_GROUP_DEPTH)]
    edge = _edge(objects={"groups": _chain(MAX_GROUP_DEPTH, prefix="f", leaf="g0")})
    edge[0]["policies"] = [{"name": "inbound", "rules": [_rule(sources=["f0"])]}]
    data = _inventory(objects={**VALID["objects"], "groups": groups}, firewalls=edge)
    compiled = compile_inventory(Inventory.model_validate(data), bdd)
    assert not compiled.policies["edge", "inbound"].states[0].rule.traffic.is_empty


@pytest.mark.parametrize("depth", [MAX_GROUP_DEPTH + 1, 1100])
def test_nesting_too_deep(depth):
    data = _inventory(objects={**VALID["objects"], "groups": [*VALID["objects"]["groups"], *_chain(depth)]})
    message = f"global group 'g0' nests {depth} groups deep, more than {MAX_GROUP_DEPTH}"
    with pytest.raises(ValidationError, match=message):
        Inventory.model_validate(data)


def test_long_cycle_is_still_a_cycle():
    graph = {f"g{i:04}": [f"g{(i + 1) % 1100:04}"] for i in range(1100)}
    with pytest.raises(ValueError, match="group cycle: g0000 -> g0001 -> .* -> g1099 -> g0000"):
        acyclic_validator(graph)


def test_too_deep_chain_entered_from_its_inner_end():
    # The walk starts at the innermost group n000 and reaches n064 last, through finished groups.
    graph = {f"n{i:03}": [f"n{i - 1:03}"] if i else ["leaf"] for i in range(MAX_GROUP_DEPTH + 1)}
    with pytest.raises(ValueError, match=f"group 'n064' nests 65 groups deep, more than {MAX_GROUP_DEPTH}"):
        acyclic_validator(graph)
    acyclic_validator(graph, max_depth=MAX_GROUP_DEPTH + 1)
