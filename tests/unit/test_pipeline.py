"""Tests for the pipeline."""

import json
from collections.abc import Callable
from pathlib import Path

import pytest
import yaml

from fireman import LoadError, Pipeline, Resource, Source, file_source, pipeline
from fireman.bdd import BDD
from fireman.model import Anomaly, Finding, Inventory, PolicyFindings, RuleId
from fireman.model.types import DefaultActionT
from fireman.store import Store
from fireman.util.validators import MAX_MEMBERS

YAML = """\
addresses:
  - {name: lan, values: [10.0.0.0/8]}
services:
  - name: web
    entries: [{protocol: 6, ports: [80, 80]}]
firewalls:
  - name: edge
    addresses:
      - {name: lan, values: [10.1.0.0/16]}
    policies:
      - name: inbound
        rules:
          - {order_id: 0, name: wide, action: accept, sources: [any], destinations: [any], services: [any]}
          - {order_id: 1, name: narrow, action: deny, sources: [lan], destinations: [any], services: [web]}
"""


FQDN_YAML = """\
fqdns:
  - {name: site, fqdn: site.example.com, addresses: [10.0.0.0/8], resolved_at: "2026-01-01T00:00:00Z"}
  - {name: cdn, fqdn: cdn.example.com, addresses: [10.1.0.1]}
firewalls:
  - name: edge
    policies:
      - name: inbound
        rules:
          - {order_id: 1, name: a, action: accept, sources: [site], destinations: [any], services: [any]}
          - {order_id: 2, name: b, action: deny, sources: [cdn], destinations: [any], services: [any]}
"""


def rule(order_id: int, name: str = "r", src: str = "any") -> dict:
    return {
        "order_id": order_id,
        "name": name,
        "action": "accept",
        "sources": [src],
        "destinations": ["any"],
        "services": ["any"],
    }


def rules(
    items: list[object], firewall: str = "edge", policy: str = "inbound", default_action: DefaultActionT | None = None
) -> Resource:
    return Resource("rules", lambda: items, firewall=firewall, policy=policy, default_action=default_action)


def addresses(items: list[object], firewall: str | None = None) -> Resource:
    return Resource("addresses", lambda: items, firewall=firewall)


def test_yaml_end_to_end(bdd: BDD, tmp_path: Path) -> None:
    path = tmp_path / "p.yaml"
    path.write_text(YAML, encoding="utf-8")
    result = Pipeline().run(file_source(path), bdd=bdd)
    (finding,) = result.policies["edge", "inbound"].classify()
    assert (finding.rule, finding.anomaly, finding.related) == (
        RuleId(order_id=1, name="narrow"),
        Anomaly.SHADOWED,
        (RuleId(order_id=0, name="wide"),),
    )


def test_sources_merge_into_one_firewall(bdd: BDD) -> None:
    objects = Source((addresses([{"name": "a", "values": ["10.0.0.0/24"]}], "edge"),))
    policy = Source((rules([rule(0, src="a")]),))
    result = Pipeline().run(policy, objects, bdd=bdd)
    assert list(result.policies) == [("edge", "inbound")]
    assert set(result.catalogs) == {None, "edge"}


def test_item_problems_are_reported_together(bdd: BDD) -> None:
    def boom(_: object) -> object:
        raise ValueError("bad row")

    bad_model = addresses([{"name": "a", "values": ["10.0.0.1/24"]}])
    bad_map = rules([rule(0), "x"]).add_map(boom)
    with pytest.raises(LoadError) as info:
        Pipeline().run(Source((bad_model, bad_map)), bdd=bdd)
    assert {(p.resource, p.index, p.scope) for p in info.value.problems} == {
        ("addresses", 0, "global"),
        ("rules", 0, "edge/inbound"),
        ("rules", 1, "edge/inbound"),
    }


def test_bad_scopes_are_problems_collected_with_the_rest(bdd: BDD) -> None:
    homeless = Resource("rules", lambda: [rule(0)])
    owned = Resource("addresses", lambda: [], firewall="edge", policy="p")
    bad_item = addresses([{"name": "a", "values": ["10.0.0.1/24"]}])
    with pytest.raises(LoadError) as info:
        Pipeline().load(Source((homeless, owned, bad_item)))
    assert [(p.resource, p.index, p.scope, p.message) for p in info.value.problems] == [
        ("rules", None, None, "need both a firewall and a policy"),
        ("addresses", None, None, "cannot have a policy"),
        ("addresses", 0, "global", info.value.problems[2].message),
    ]
    assert str(info.value.problems[0]) == "rules: need both a firewall and a policy"


@pytest.mark.parametrize(
    ("changes", "order_id", "name"),
    [
        ({}, 10, "r"),
        ({"order_id": "10"}, None, "r"),
        ({"order_id": True}, None, "r"),
        ({"order_id": -1, "name": " r"}, None, None),
        ({"order_id": 0, "name": None}, 0, None),
    ],
)
def test_rejected_rule_keeps_only_valid_identity(changes: dict, order_id: int | None, name: str | None) -> None:
    with pytest.raises(LoadError) as info:
        Pipeline().load(Source((rules([{**rule(10), "action": "drop", **changes}, "not a mapping"]),)))
    first, *_, last = info.value.problems
    assert (first.index, first.order_id, first.name) == (0, order_id, name)
    assert (last.index, last.order_id, last.name) == (1, None, None)


def test_list_limit_error_names_the_rule() -> None:
    sources = [f"10.0.{i // 256}.{i % 256}" for i in range(MAX_MEMBERS + 1)]
    with pytest.raises(LoadError) as info:
        Pipeline().load(Source((rules([{**rule(30), "sources": sources}]),)))
    assert str(info.value.problems[0]) == (
        f"edge/inbound rule 'r' (order_id 30) sources: Tuple should have at most {MAX_MEMBERS} items "
        f"after validation, not {MAX_MEMBERS + 1} [rules[0]]"
    )


def test_rejected_object_keeps_only_its_name() -> None:
    with pytest.raises(LoadError) as info:
        Pipeline().load(Source((addresses([{"name": "lan", "order_id": 1, "values": ["nope"]}]),)))
    assert {(p.order_id, p.name) for p in info.value.problems} == {(None, "lan")}


def test_problem_messages_drop_pydantic_prefix(bdd: BDD) -> None:
    bad = Resource("services", lambda: [{"name": "s", "entries": [{"protocol": 6, "ports": [1, 70000]}]}])
    with pytest.raises(LoadError) as info:
        Pipeline().run(Source((bad,)), bdd=bdd)
    assert info.value.problems[0].message == "port 70000 is outside 0-65535"


def test_unknown_name_is_an_inventory_problem(bdd: BDD) -> None:
    with pytest.raises(LoadError) as info:
        Pipeline().run(Source((rules([rule(0, src="ghost")]),)), bdd=bdd)
    (problem,) = info.value.problems
    assert (problem.resource, problem.index, problem.loc) == ("rules", None, ("sources",))
    assert (problem.scope, problem.order_id, problem.name) == ("edge/inbound", 0, "r")
    assert problem.message == "unknown address name or invalid address 'ghost'"
    assert str(problem) == "edge/inbound rule 'r' (order_id 0) sources: unknown address name or invalid address 'ghost'"


def test_duplicate_order_id_across_resources(bdd: BDD) -> None:
    with pytest.raises(LoadError) as info:
        Pipeline().run(Source((rules([rule(0, "a")]), rules([rule(0, "b")]))), bdd=bdd)
    assert {p.scope for p in info.value.problems} == {"edge/inbound"}
    assert "order_id" in str(info.value)


def test_fqdn_yaml_end_to_end(bdd: BDD, tmp_path: Path) -> None:
    path = tmp_path / "f.yaml"
    path.write_text(FQDN_YAML, encoding="utf-8")
    findings = Pipeline().run(file_source(path), bdd=bdd).policies["edge", "inbound"].classify()
    a, b = RuleId(order_id=1, name="a"), RuleId(order_id=2, name="b")
    assert findings == (Finding(rule=b, anomaly=Anomaly.SHADOWED, related=(a,)),)


EMPTY_YAML = """\
addresses:
  - {name: lab, values: [10.1.0.0/16]}
  - {name: lan, values: [10.0.0.0/8]}
groups:
  - {name: lab-not-lan, kind: address, include: [lab], exclude: [lan]}
firewalls:
  - name: edge
    policies:
      - name: inbound
        rules:
          - {order_id: 1, name: a, action: accept, sources: [lab-not-lan], destinations: [any], services: [any]}
"""


def test_group_excluding_its_include_is_empty(bdd: BDD, tmp_path: Path) -> None:
    path = tmp_path / "f.yaml"
    path.write_text(EMPTY_YAML, encoding="utf-8")
    findings = Pipeline().run(file_source(path), bdd=bdd).policies["edge", "inbound"].classify()
    assert findings == (Finding(rule=RuleId(order_id=1, name="a"), anomaly=Anomaly.EMPTY, related=()),)


LEGACY_YAML = """\
firewalls:
  - name: old
    policies:
      - name: in
        rules:
          - {order_id: 0, name: wide, action: accept, sources: [10.0.0.0/8], destinations: [any], services: [any]}
          - name: narrow
            order_id: 1
            action: deny
            sources: [10.1.0.0/16]
            destinations: [192.168.0.1]
            services: [{protocol: 6, ports: [80, 80]}]
"""


def test_legacy_yaml_literals(bdd: BDD, tmp_path: Path) -> None:
    path = tmp_path / "legacy.yaml"
    path.write_text(LEGACY_YAML, encoding="utf-8")
    inventory = Pipeline().load(file_source(path))
    assert Inventory.model_validate(inventory.model_dump(mode="json")) == inventory
    findings = Pipeline().run(file_source(path), bdd=bdd).policies["old", "in"].classify()
    assert [(f.rule, f.anomaly, f.related) for f in findings] == [
        (RuleId(order_id=1, name="narrow"), Anomaly.SHADOWED, (RuleId(order_id=0, name="wide"),))
    ]


def test_legacy_json_literals(bdd: BDD, tmp_path: Path) -> None:
    path = tmp_path / "legacy.json"
    path.write_text(json.dumps(yaml.safe_load(LEGACY_YAML)), encoding="utf-8")
    findings = Pipeline().run(file_source(path), bdd=bdd).policies["old", "in"].classify()
    assert [f.anomaly for f in findings] == [Anomaly.SHADOWED]


TWO = """\
firewalls:
  - name: a
    policies:
      - name: p
        rules:
          - {order_id: 1, name: x, action: accept, sources: [any], destinations: [any], services: [any]}
          - {order_id: 2, name: y, action: deny, sources: [any], destinations: [any], services: [any]}
  - name: b
    policies:
      - name: p
        rules:
          - {order_id: 1, name: x, action: accept, sources: [any], destinations: [any], services: [any]}
      - name: clean
        rules: []
"""


def _spy(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    calls: list[list[str]] = []
    real = pipeline.compile_inventory

    def spy(inventory: Inventory, bdd: BDD) -> object:
        calls.append([fw.name for fw in inventory.firewalls])
        return real(inventory, bdd)

    monkeypatch.setattr(pipeline, "compile_inventory", spy)
    return calls


def test_classify_reuses_unchanged_firewalls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "p.yaml"
    path.write_text(TWO, encoding="utf-8")
    store = Store(tmp_path / "store")
    bdd_factory = _factory([])
    first = Pipeline().classify(Pipeline().load(file_source(path)), make_bdd=bdd_factory, store=store).policies
    assert first == Pipeline().classify(Pipeline().load(file_source(path)), make_bdd=bdd_factory).policies
    assert [(f.firewall, f.policy) for f in first] == [("a", "p"), ("b", "p"), ("b", "clean")]
    assert not any(f.cached for f in first)

    calls = _spy(monkeypatch)
    again = Pipeline().classify(Pipeline().load(file_source(path)), make_bdd=bdd_factory, store=store).policies
    assert calls == []
    assert all(f.cached for f in again)
    assert [f.model_copy(update={"cached": False}) for f in again] == list(first)

    path.write_text(TWO.replace("action: deny", "action: accept"), encoding="utf-8")
    changed = Pipeline().classify(Pipeline().load(file_source(path)), make_bdd=bdd_factory, store=store).policies
    assert calls == [["a"]]
    fresh = Pipeline().classify(Pipeline().load(file_source(path)), make_bdd=bdd_factory).policies
    assert [f.model_copy(update={"cached": False}) for f in changed] == list(fresh)
    assert changed[0] != first[0]
    assert [f.cached for f in changed] == [False, True, True]

    calls.clear()
    refreshed = (
        Pipeline().classify(Pipeline().load(file_source(path)), make_bdd=bdd_factory, store=store, reuse=False).policies
    )
    assert [f.model_copy(update={"cached": False}) for f in changed] == list(refreshed)
    assert not any(f.cached for f in refreshed)
    assert calls == [["a"], ["b"]]
    calls.clear()
    assert all(
        f.cached
        for f in Pipeline().classify(Pipeline().load(file_source(path)), make_bdd=bdd_factory, store=store).policies
    )
    assert calls == []


def test_classify_names_cached_firewalls(tmp_path: Path) -> None:
    path = tmp_path / "p.yaml"
    path.write_text(TWO + "  - {name: empty, addresses: []}\n", encoding="utf-8")
    store = Store(tmp_path / "store")
    inventory = Pipeline().load(file_source(path))
    first = Pipeline().classify(inventory, make_bdd=_factory([]), store=store)
    assert first.cached == ()
    assert first.policies == Pipeline().classify(inventory, make_bdd=_factory([])).policies
    again = Pipeline().classify(inventory, make_bdd=_factory([]), store=store)
    assert again.cached == ("a", "b", "empty")
    assert Pipeline().classify(inventory, make_bdd=_factory([]), store=store, reuse=False).cached == ()


def _factory(made: list[BDD]) -> Callable[[], BDD]:
    def make() -> BDD:
        made.append(BDD(nodes=1 << 16, cache=1 << 14, threads=1))
        return made[-1]

    return make


def test_classify_one_manager_per_missed_firewall(bdd: BDD, tmp_path: Path) -> None:
    path = tmp_path / "p.yaml"
    path.write_text(TWO, encoding="utf-8")
    store = Store(tmp_path / "store")
    inventory = Pipeline().load(file_source(path))
    made: list[BDD] = []
    first = Pipeline().classify(inventory, make_bdd=_factory(made), store=store).policies
    assert len(made) == 2
    shared = Pipeline().run(file_source(path), bdd=bdd)
    assert first == tuple(
        PolicyFindings(firewall=fw, policy=pol, findings=comp.classify()) for (fw, pol), comp in shared.policies.items()
    )
    assert Pipeline().classify(inventory, make_bdd=_factory(made), store=store).policies != first
    assert len(made) == 2


def _inventory_problems(*resources: Resource, bdd: BDD) -> set[tuple[str | None, str]]:
    with pytest.raises(LoadError) as info:
        Pipeline().run(Source(resources), bdd=bdd)
    return {(p.scope, p.message) for p in info.value.problems}


def test_cross_check_problems_are_scoped(bdd: BDD) -> None:
    found = _inventory_problems(
        rules([rule(10, src="nosuch")]),
        Resource("groups", lambda: [{"kind": "address", "name": "g", "include": ["nosuch"]}]),
        addresses([{"name": "lan", "values": ["10.0.0.0/8"]}]),
        Resource(
            "services", lambda: [{"name": "lan", "entries": [{"protocol": 6, "ports": [80, 80]}]}], firewall="edge"
        ),
        bdd=bdd,
    )
    assert found == {
        ("global", "address group 'g' include: unknown address name 'nosuch'"),
        ("edge/inbound", "unknown address name or invalid address 'nosuch'"),
        ("edge", "overrides 'lan' (address) with service"),
    }


def test_group_cycle_is_scoped(bdd: BDD) -> None:
    groups = [
        {"kind": "address", "name": "a", "include": ["b"]},
        {"kind": "address", "name": "b", "include": ["a"]},
    ]
    found = _inventory_problems(Resource("groups", lambda: groups, firewall="edge"), bdd=bdd)
    assert found == {("edge", "group cycle: a -> b -> a")}


def test_model_validate_keeps_full_text() -> None:
    data = {"firewalls": [{"name": "edge", "policies": [{"name": "inbound", "rules": [rule(10, src="nosuch")]}]}]}
    with pytest.raises(ValueError, match=r"policy 'inbound' rule 'r' \(order_id 10\) sources: unknown address name"):
        Inventory.model_validate(data)


def test_bad_only_value_gives_one_problem(tmp_path: Path) -> None:
    path = tmp_path / "a.yaml"
    path.write_text('addresses:\n  - {name: a, values: ["10.0.0.1/8"]}\n  - {name: b, values: []}\n', encoding="utf-8")
    with pytest.raises(LoadError) as caught:
        Pipeline().load(file_source(path))
    assert [str(p) for p in caught.value.problems] == [
        "global/addresses[0].values.0.network: Input is not a valid IPv4 network",
        "global/addresses[1].values: Tuple should have at least 1 item after validation, not 0",
    ]


def _defaults(inventory: Inventory) -> dict[tuple[str, str], str]:
    return {(fw.name, p.name): p.default_action for fw in inventory.firewalls for p in fw.policies}


def test_default_action_comes_from_whichever_part_states_it(bdd: BDD) -> None:
    """One part of a policy may state it, or several may agree; a policy that states none denies."""
    stated = rules([rule(1)], default_action="accept")
    same = rules([rule(2, name="s")], default_action="accept")
    silent = rules([rule(3, name="t")])
    other = rules([rule(1)], policy="outbound")
    inventory = Pipeline().load(Source((silent, stated)), Source((same, other)))
    assert _defaults(inventory) == {("edge", "inbound"): "accept", ("edge", "outbound"): "deny"}
    assert Pipeline().run(Source((silent, stated)), bdd=bdd).policies["edge", "inbound"].default_action == "accept"


def test_parts_that_disagree_are_a_problem_reported_with_the_rest() -> None:
    parts = (
        rules([rule(1)], default_action="accept"),
        rules([rule(2, name="s")], default_action="deny"),
        rules([rule(3, name="t")], default_action="deny"),
        rules([rule(4, name="u")], default_action="unknown"),
        addresses([{"name": "a", "values": ["10.0.0.1/24"]}]),
    )
    with pytest.raises(LoadError) as info:
        Pipeline().load(Source(parts))
    found = {(p.resource, p.scope, p.loc, p.message) for p in info.value.problems}
    assert found == {
        ("addresses", "global", ("values", 0, "network"), "Input is not a valid IPv4 network"),
        (
            "inventory",
            "edge/inbound",
            ("default_action",),
            "parts of this policy disagree: 'accept', 'deny', 'unknown'",
        ),
    }


def test_only_rules_in_a_valid_scope_take_part_in_a_disagreement() -> None:
    """Scopes that print alike stay apart, and a misplaced resource gets its own problem only."""
    parts = (
        rules([], firewall="a/b", policy="c", default_action="accept"),
        rules([], firewall="a/b", policy="c", default_action="deny"),
        rules([], firewall="a", policy="b/c", default_action="accept"),
        rules([], firewall="a", policy="b/c", default_action="unknown"),
        rules([], default_action="deny"),
        Resource("addresses", list, firewall="edge", policy="inbound", default_action="accept"),
    )
    with pytest.raises(LoadError) as info:
        Pipeline().load(Source(parts))
    assert [p.message for p in info.value.problems] == [
        "cannot have a policy",
        "parts of this policy disagree: 'accept', 'deny'",
        "parts of this policy disagree: 'accept', 'unknown'",
    ]


def test_same_policy_name_on_two_firewalls_does_not_conflict() -> None:
    one = rules([rule(1)], firewall="a", default_action="accept")
    two = rules([rule(1)], firewall="b", default_action="unknown")
    assert _defaults(Pipeline().load(Source((one, two)))) == {("a", "inbound"): "accept", ("b", "inbound"): "unknown"}


def test_disagreement_across_files(tmp_path: Path) -> None:
    files = []
    for name, value in (("a.yaml", "accept"), ("b.yaml", "deny")):
        f = tmp_path / name
        f.write_text(
            f"firewalls:\n  - name: e\n    policies: [{{name: p, default_action: {value}}}]\n", encoding="utf-8"
        )
        files.append(file_source(f))
    with pytest.raises(LoadError, match="parts of this policy disagree"):
        Pipeline().load(*files)
