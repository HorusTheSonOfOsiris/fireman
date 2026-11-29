"""Test name usage over an inventory."""

import pytest

from fireman.model import Inventory, Usage
from fireman.model.usage import GroupUse, RuleUse


def rule(order_id: int, src: str = "any", svc: str = "any") -> dict:
    """Rule dict."""
    return {
        "order_id": order_id,
        "name": f"r{order_id}",
        "action": "accept",
        "sources": [src],
        "destinations": ["any"],
        "services": [svc],
    }


def group(name: str, *include: str, exclude: tuple[str, ...] = ()) -> dict:
    """Address group dict."""
    return {"kind": "address", "name": name, "include": list(include), "exclude": list(exclude)}


INVENTORY = Inventory.model_validate(
    {
        "objects": {
            "addresses": [{"name": "a", "values": ["10.0.0.0/8"]}, {"name": "b", "values": ["11.0.0.0/8"]}],
            "services": [{"name": "web", "entries": [{"protocol": 6, "ports": [80, 80]}]}],
            "groups": [group("g_in", "a"), group("g_out", "b", exclude=("a",)), group("g_top", "g_in")],
        },
        "firewalls": [
            {
                "name": "edge",
                "objects": {
                    "addresses": [{"name": "a", "values": ["192.168.0.0/16"]}],
                    "groups": [group("l_top", "a")],
                },
                "policies": [{"name": "p", "rules": [rule(2, "g_top"), rule(1, "a", "web"), rule(3, "l_top")]}],
            },
            {"name": "dc", "policies": [{"name": "p", "rules": [rule(1, "g_out"), rule(2, "a")]}]},
        ],
    }
)


def test_transitive_with_via():
    """Direct and nested uses are found, each with the nearest group as ``via``."""
    found = Usage(INVENTORY).of(None, "a")
    assert found.kind == "address"
    assert found.groups == (
        GroupUse(scope=None, name="g_in"),
        GroupUse(scope=None, name="g_out"),
        GroupUse(scope=None, name="g_top", via="g_in"),
    )
    assert found.rules == (
        RuleUse(firewall="dc", policy="p", order_id=1, name="r1", via="g_out"),
        RuleUse(firewall="dc", policy="p", order_id=2, name="r2"),
        RuleUse(firewall="edge", policy="p", order_id=2, name="r2", via="g_top"),
    )


def test_override_shadows_global():
    """A firewall object takes its own uses; global groups and rules of other firewalls stay with the global."""
    found = Usage(INVENTORY).of("edge", "a")
    assert found.scope == "edge"
    assert found.groups == (GroupUse(scope="edge", name="l_top"),)
    assert [(r.order_id, r.via) for r in found.rules] == [(1, None), (3, "l_top")]
    # Seen from a firewall without an override, the name is the global one.
    assert Usage(INVENTORY).of("dc", "a") == Usage(INVENTORY).of(None, "a")


def test_service_and_unknown():
    """Kinds are told apart, and unknown names or firewalls raise ``KeyError``."""
    usage = Usage(INVENTORY)
    assert usage.of(None, "web").kind == "service"
    assert [(r.firewall, r.order_id) for r in usage.of(None, "web").rules] == [("edge", 1)]
    with pytest.raises(KeyError, match="unknown name"):
        usage.of(None, "nope")
    with pytest.raises(KeyError, match="unknown firewall"):
        usage.of("nope", "a")


def test_literals_are_ignored():
    """Literals and entries in rules are not names: no uses, and no error for them."""
    inventory = Inventory.model_validate(
        {
            "objects": {"addresses": [{"name": "a", "values": ["10.0.0.0/8"]}]},
            "firewalls": [
                {
                    "name": "fw",
                    "policies": [
                        {
                            "name": "p",
                            "rules": [
                                {
                                    "order_id": 0,
                                    "name": "r",
                                    "action": "accept",
                                    "sources": ["10.1.0.0/16", "a"],
                                    "destinations": ["192.168.0.1"],
                                    "services": [{"protocol": 6, "ports": [80, 80]}],
                                }
                            ],
                        }
                    ],
                }
            ],
        }
    )
    usage = Usage(inventory)
    assert [r.name for r in usage.of(None, "a").rules] == ["r"]
    with pytest.raises(KeyError):
        usage.of(None, "10.1.0.0/16")
    assert set(usage.by_rule) == {(None, "a")}
