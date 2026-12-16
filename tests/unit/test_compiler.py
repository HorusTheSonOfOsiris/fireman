"""Test the inventory compiler."""

import pytest

from fireman import ANY, icmp, tcp, traffic
from fireman.bdd import BDD
from fireman.core.compiled import TrafficRule
from fireman.core.compiler import compile_inventory
from fireman.model import Anomaly, IcmpEntry, Inventory, PortEntry
from fireman.model.catalog import GroupRef, RuleRef


def addr(name: str, *values: str) -> dict:
    """Address object dict."""
    return {"name": name, "values": list(values)}


def group(name: str, *include: str, exclude: tuple[str, ...] = (), kind: str = "address") -> dict:
    """Group dict."""
    return {"kind": kind, "name": name, "include": list(include), "exclude": list(exclude)}


def rule(
    order_id: int, action: str = "accept", src: str = "a", dst: str = "any", svc: str | dict = "any", **kw
) -> dict:
    """Rule dict."""
    return {
        "order_id": order_id,
        "name": f"r{order_id}",
        "action": action,
        "sources": [src],
        "destinations": [dst],
        "services": [svc],
        **kw,
    }


def fw(name: str, rules: list[dict], **objects: list[dict]) -> dict:
    """Firewall dict with one policy ``p``."""
    return {"name": name, "objects": objects, "policies": [{"name": "p", "rules": rules}]}


def compile_(bdd: BDD, **data):
    """Validate and compile an inventory."""
    return compile_inventory(Inventory.model_validate(data), bdd)


def first(compiled, firewall: str, n: int = 0):
    """Traffic of the n-th rule of firewall's policy ``p``."""
    return compiled.policies[firewall, "p"].states[n].rule.traffic


def test_override_wins_only_in_its_firewall(bdd: BDD):
    """A firewall override replaces the global object; other firewalls keep the global one."""
    c = compile_(
        bdd,
        objects={"addresses": [addr("a", "10.0.0.0/24")]},
        firewalls=[fw("f1", [rule(0)], addresses=[addr("a", "10.9.0.0/24")]), fw("f2", [rule(0)])],
    )
    assert first(c, "f1") == traffic(bdd, ["10.9.0.0/24"], [ANY], ANY)
    assert first(c, "f2") == traffic(bdd, ["10.0.0.0/24"], [ANY], ANY)


def test_global_group_ignores_override(bdd: BDD):
    """A global group keeps the global definition even when used from an overriding firewall."""
    c = compile_(
        bdd,
        objects={"addresses": [addr("a", "10.0.0.0/24")], "groups": [group("g", "a")]},
        firewalls=[fw("f1", [rule(0, src="g")], addresses=[addr("a", "10.9.0.0/24")])],
    )
    assert first(c, "f1") == traffic(bdd, ["10.0.0.0/24"], [ANY], ANY)


def test_firewall_group_mixes_scopes(bdd: BDD):
    """A firewall group sees its own objects first and global ones otherwise."""
    c = compile_(
        bdd,
        objects={"addresses": [addr("a", "10.0.0.0/24"), addr("b", "10.1.0.0/24")]},
        firewalls=[fw("f1", [rule(0, src="g")], addresses=[addr("a", "10.9.0.0/24")], groups=[group("g", "a", "b")])],
    )
    assert first(c, "f1") == traffic(bdd, ["10.9.0.0/24", "10.1.0.0/24"], [ANY], ANY)


def test_any_negation_exclude_and_axes(bdd: BDD):
    """``ANY``, negation, group exclude, destination axis and services all resolve."""
    c = compile_(
        bdd,
        objects={
            "addresses": [addr("a", "10.0.0.0/24"), addr("b", "10.0.0.0/25")],
            "services": [{"name": "web", "entries": [{"protocol": 6, "ports": [80, 80]}]}],
            "groups": [group("g", "a", exclude=("b",))],
        },
        firewalls=[
            fw(
                "f1",
                [
                    rule(0, src="any", dst="g", svc="web"),
                    rule(1, src="b", source_negate=True, dst="any", svc="web", service_negate=True),
                ],
            )
        ],
    )
    assert first(c, "f1") == traffic(bdd, [ANY], ["10.0.0.128/25"], tcp(80))
    everything = traffic(bdd, [ANY], [ANY], ANY)
    assert first(c, "f1", 1) == everything - traffic(bdd, ["10.0.0.0/25"], [ANY], ANY) - traffic(
        bdd, [ANY], [ANY], tcp(80)
    )
    assert [s.rule.negated for s in c.policies["f1", "p"].states[:2]] == [False, True]


def test_rules_sorted_by_order_id(bdd: BDD):
    """Rules and compiled states follow ``order_id``, not input order."""
    c = compile_(
        bdd,
        objects={"addresses": [addr("a", "10.0.0.1")]},
        firewalls=[fw("f1", [rule(5, "deny"), rule(1)])],
    )
    assert [r.order_id for r in c.rules["f1", "p"]] == [1, 5]
    assert [s.rule.action for s in c.policies["f1", "p"].states[:2]] == ["accept", "deny"]


def test_catalog_usage(bdd: BDD):
    """Uses go to the definition they resolve to; ``ANY`` never appears; equal sets share ``by_set``."""
    c = compile_(
        bdd,
        objects={"addresses": [addr("a", "10.0.0.0/24"), addr("same", "10.0.0.0/24")], "groups": [group("g", "a")]},
        firewalls=[
            fw("f1", [rule(0, src="a")], addresses=[addr("a", "10.9.0.0/24")], groups=[group("fg", "a")]),
            fw("f2", [rule(3, src="a"), rule(4, src="g")]),
        ],
    )
    top, f1 = c.catalogs[None], c.catalogs["f1"]
    assert top.used_by_rule["a"] == {RuleRef("f2", "p", 3)}
    assert top.used_by_rule["g"] == {RuleRef("f2", "p", 4)}
    assert top.used_by_group["a"] == {GroupRef(None, "g")}
    assert "any" not in top.used_by_rule
    assert f1.used_by_rule["a"] == {RuleRef("f1", "p", 0)}
    assert f1.used_by_group["a"] == {GroupRef("f1", "fg")}
    assert top.by_set[top.sets["a"].node] == ("a", "same", "g")
    assert f1.by_set[f1.sets["a"].node] == ("a", "fg")


def test_global_object_used_on_two_firewalls(bdd: BDD):
    """A global object lists the rules of every firewall that uses it."""
    c = compile_(
        bdd,
        objects={"addresses": [addr("a", "10.0.0.1")]},
        firewalls=[fw("f1", [rule(0)]), fw("f2", [rule(2)])],
    )
    assert c.catalogs[None].used_by_rule["a"] == {RuleRef("f1", "p", 0), RuleRef("f2", "p", 2)}


def test_classify_shadowed(bdd: BDD):
    """A narrower deny after a wider accept is shadowed."""
    c = compile_(
        bdd,
        objects={"addresses": [addr("wide", "10.0.0.0/8"), addr("narrow", "10.1.0.0/16")]},
        firewalls=[fw("f1", [rule(0, src="wide"), rule(1, "deny", src="narrow")])],
    )
    assert any(f.rule.name == "r1" and f.anomaly == Anomaly.SHADOWED for f in c.policies["f1", "p"].classify())


def fqdn(name: str, *addresses: str) -> dict:
    """FQDN object dict."""
    return {"name": name, "fqdn": f"{name}.example.com", "addresses": list(addresses)}


def test_fqdn_compiles_like_an_address_object(bdd: BDD):
    """A resolved FQDN gives the same traffic as an address object with its addresses."""
    c = compile_(bdd, firewalls=[fw("f", [rule(0)], fqdns=[fqdn("a", "10.0.0.0/24")])])
    assert first(c, "f") == traffic(bdd, ["10.0.0.0/24"], [ANY], ANY)


def test_fqdn_in_group_exclude(bdd: BDD):
    """A group can exclude an FQDN's addresses."""
    objects = {"fqdns": [fqdn("a", "10.0.0.1"), fqdn("b", "10.0.0.0/31")], "groups": [group("g", "b", exclude=("a",))]}
    c = compile_(bdd, objects=objects, firewalls=[fw("f", [rule(0, src="g")])])
    assert first(c, "f") == traffic(bdd, ["10.0.0.0/32"], [ANY], ANY)


def test_firewall_overrides_fqdn(bdd: BDD):
    """A firewall's own FQDN beats the global one; others keep the global addresses."""
    c = compile_(
        bdd,
        objects={"fqdns": [fqdn("a", "10.8.0.0/24")]},
        firewalls=[fw("f1", [rule(0)], fqdns=[fqdn("a", "10.9.0.0/24")]), fw("f2", [rule(0)])],
    )
    assert first(c, "f1") == traffic(bdd, ["10.9.0.0/24"], [ANY], ANY)
    assert first(c, "f2") == traffic(bdd, ["10.8.0.0/24"], [ANY], ANY)


def svc(name: str, *entries: dict) -> dict:
    """Service object dict."""
    return {"name": name, "entries": list(entries)}


def request_inventory(bdd: BDD):
    """Global ``a`` and ``web``, firewall ``f`` overrides ``a``."""
    return compile_(
        bdd,
        objects={
            "addresses": [addr("a", "10.0.0.0/24"), addr("10.1.0.0/16", "192.168.0.0/24")],
            "services": [svc("web", {"protocol": 6, "ports": [80, 80]})],
        },
        firewalls=[
            fw(
                "f",
                [rule(0, "deny", src="a", dst="any", svc="web")],
                addresses=[addr("a", "10.9.0.0/24")],
            )
        ],
    )


def test_request_names_literals_and_any(bdd: BDD):
    c = request_inventory(bdd)
    # firewall override wins over the global name
    assert c.request("f", ["a"], ["any"], ["web"]) == traffic(bdd, ["10.9.0.0/24"], [ANY], tcp(80))
    # literals and entries
    entries = [PortEntry(protocol=6, ports=(443, 443)), IcmpEntry(protocol=1, icmp_type=8)]
    assert c.request("f", ["10.2.0.1"], ["10.3.0.0/16"], entries) == (
        traffic(bdd, ["10.2.0.1/32"], ["10.3.0.0/16"], tcp(443), icmp(8))
    )
    # a name that looks like a CIDR wins over the literal
    assert c.request("f", ["10.1.0.0/16"], ["any"], ["any"]) == traffic(bdd, ["192.168.0.0/24"], [ANY], ANY)
    assert c.request("f", ["any"], ["any"], ["any"]) == traffic(bdd, [ANY], [ANY], ANY)


def test_request_places_in_policy(bdd: BDD):
    c = request_inventory(bdd)
    request = c.request("f", ["10.9.0.0/24"], ["any"], [PortEntry(protocol=6, ports=(80, 80))])
    placement = c.policies["f", "p"].place(TrafficRule("deny", request))
    assert placement.granted
    assert not placement.missing


def test_request_problems_collected_in_one_error(bdd: BDD):
    c = request_inventory(bdd)
    with pytest.raises(ValueError) as e:
        c.request("f", ["web", "nope"], ["10.0.0.1/24"], ["a", "tcp/80"])
    # the same words as the inventory's checks, one line per value, led by the field
    assert str(e.value).splitlines() == [
        "sources: 'web' is service, expected address",
        "sources: unknown address name or invalid address 'nope'",
        "destinations: unknown address name or invalid address '10.0.0.1/24'",
        "services: 'a' is address, expected service",
        "services: unknown service name 'tcp/80'",
    ]


def test_request_unknown_firewall(bdd: BDD):
    with pytest.raises(KeyError):
        request_inventory(bdd).request("nope", ["any"], ["any"], ["any"])


# Rules with literals


def test_literal_only_firewall_classifies(bdd: BDD):
    """No objects at all: literals and entries resolve and a narrower deny is shadowed."""
    entry = {"protocol": 6, "ports": [80, 80]}
    c = compile_(
        bdd,
        firewalls=[
            fw(
                "legacy",
                [
                    rule(0, src="10.0.0.0/8", dst="any", svc=entry),
                    rule(1, "deny", src="10.1.0.0/16", dst="192.168.0.1", svc=entry),
                ],
            )
        ],
    )
    assert first(c, "legacy", 1) == traffic(bdd, ["10.1.0.0/16"], ["192.168.0.1/32"], tcp(80))
    assert [(f.rule.name, f.anomaly) for f in c.policies["legacy", "p"].classify()] == [("r1", Anomaly.SHADOWED)]


def test_rule_mixes_names_and_literals(bdd: BDD):
    """A list unions a name and a literal; usage tracks the name only."""
    c = compile_(
        bdd,
        objects={"addresses": [addr("a", "10.0.0.0/24")]},
        firewalls=[fw("f", [rule(0, **{"sources": ["a", "172.16.0.0/12"], "services": ["any"]})])],
    )
    assert first(c, "f") == traffic(bdd, ["10.0.0.0/24", "172.16.0.0/12"], [ANY], ANY)
    assert c.catalogs[None].used_by_rule == {"a": {RuleRef("f", "p", 0)}}


def test_defined_name_beats_literal_in_rule(bdd: BDD):
    """A name that looks like a CIDR resolves to the object, not the literal."""
    c = compile_(
        bdd,
        objects={"addresses": [addr("10.1.0.0/16", "192.168.0.0/24")]},
        firewalls=[fw("f", [rule(0, src="10.1.0.0/16")])],
    )
    assert first(c, "f") == traffic(bdd, ["192.168.0.0/24"], [ANY], ANY)


def test_negated_literals(bdd: BDD):
    c = compile_(
        bdd,
        firewalls=[fw("f", [rule(0, src="10.0.0.0/8", source_negate=True, dst="any")])],
    )
    assert first(c, "f") == traffic(bdd, [ANY], [ANY], ANY) - traffic(bdd, ["10.0.0.0/8"], [ANY], ANY)


def test_invalid_literal_reports_context():
    with pytest.raises(ValueError) as e:
        Inventory.model_validate(
            {"firewalls": [fw("f", [rule(0, src="10.0.0.1/24", dst="not-a-name")])]},
        )
    message = str(e.value)
    assert "rule 'r0' (order_id 0) sources: unknown address name or invalid address '10.0.0.1/24'" in message
    assert "destinations: unknown address name or invalid address 'not-a-name'" in message


def test_each_policy_gets_its_own_default_action(bdd: BDD):
    """Two policies on one firewall compile with their own default action."""
    policies = [
        {"name": name, "default_action": action, "rules": [rule(0, src="10.0.0.0/8")]}
        for name, action in (("a", "accept"), ("d", "deny"), ("u", "unknown"))
    ]
    c = compile_(bdd, firewalls=[{"name": "f", "policies": policies}])
    assert {name: policy.default_action for (_, name), policy in c.policies.items()} == {
        "a": "accept",
        "d": "deny",
        "u": "unknown",
    }
    assert [len(c.policies["f", name].states) for name in ("a", "d", "u")] == [2, 2, 1]
    assert c.policies["f", "a"].states[-1].rule.action == "accept"
