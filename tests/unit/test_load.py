"""Tests for resources, sources and readers."""

import json
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from pydantic import BaseModel, field_validator

from fireman import Pipeline
from fireman.load import (
    LoadError,
    Resource,
    Source,
    csv_file,
    csv_rows,
    file_source,
    json_file,
    resource,
    source,
    yaml_file,
)
from fireman.model import Problem


class Raw(BaseModel):
    n: int


def make(items: list[object], schema: type[BaseModel] | None = None) -> Resource:
    return Resource("rules", lambda: items, schema, firewall="edge", policy="inbound")


def test_scope_label_and_scope_problem() -> None:
    assert Resource("addresses", list).scope == "global"
    assert Resource("groups", list, firewall="edge").scope == "edge"
    assert make([]).scope == "edge/inbound"
    assert make([]).scope_problem() is None
    assert Resource("rules", list).scope == "global"
    for firewall, policy in ((None, None), ("edge", None), (None, "inbound")):
        assert Resource("rules", list, firewall=firewall, policy=policy).scope_problem() == (
            "need both a firewall and a policy"
        )
    assert Resource("addresses", list, firewall="edge", policy="p").scope_problem() == "cannot have a policy"


def test_bad_names_fail_at_construction() -> None:
    with pytest.raises(ValueError, match="firewall"):
        Resource("rules", list, firewall="", policy="p")
    with pytest.raises(ValueError, match="addresses"):
        Resource("nope", list)  # ty: ignore[invalid-argument-type]


def _raise() -> None:
    raise ValueError("no")


def test_add_map_keeps_scope_and_problems_carry_it() -> None:
    res = make([1]).add_map(lambda _: _raise())
    assert (res.firewall, res.policy) == ("edge", "inbound")
    (problem,) = res.extract().problems
    assert str(problem) == "edge/inbound/rules[0]: no"
    assert str(Problem(resource="bad.yaml", index=None, loc=("firewalls", 0, "name"), message="no")) == (
        "bad.yaml: firewalls.0.name: no"
    )


class Positive(BaseModel):
    n: int

    @field_validator("n")
    @classmethod
    def positive(cls, n: int) -> int:
        if n < 1:
            raise ValueError(f"{n} is not positive")
        return n


def test_schema_messages_drop_pydantic_prefix() -> None:
    (problem,) = make([{"n": 0}], Positive).extract().problems
    assert problem.message == "0 is not positive"


def test_schema_then_maps_in_order_keep_index() -> None:
    res = make([{"n": 1}, {"n": "x"}, {"n": 3}], Raw).add_map(lambda m: m.n).add_map(lambda n: n * 10)
    out = res.extract()
    assert out.items == ((0, 10), (2, 30))
    assert [(p.index, p.loc) for p in out.problems] == [(1, ("n",))]


def test_add_map_is_immutable() -> None:
    base = make([1])
    new = base.add_map(str)
    assert base.maps == ()
    assert new.maps == (str,)
    assert new is not base


def test_map_errors_become_problems() -> None:
    def boom(x: int) -> int:
        if x == 1:
            raise ValueError("boom")
        return x

    out = make([0, 1, 2]).add_map(boom).extract()
    assert out.items == ((0, 0), (2, 2))
    assert out.problems == (Problem(resource="rules", index=1, message="boom", scope="edge/inbound"),)


def test_other_exceptions_propagate() -> None:
    def bad(_: object) -> object:
        raise RuntimeError

    with pytest.raises(RuntimeError):
        make([1]).add_map(bad).extract()


def test_problem_and_load_error_str() -> None:
    assert str(Problem(resource="rules", index=3, loc=("sources", 0), message="bad")) == "rules[3].sources.0: bad"
    assert str(Problem(resource="rules", index=3, message="boom")) == "rules[3]: boom"
    assert str(Problem(resource="addresses", index=0, message="m", scope="global")) == "global/addresses[0]: m"
    assert (
        str(Problem(resource="rules", index=3, loc=("sources", 0), message="bad", scope="edge/inbound"))
        == "edge/inbound/rules[3].sources.0: bad"
    )
    assert str(Problem(resource="policy", index=None, message="x")) == "policy: x"
    err = LoadError((Problem(resource="a", index=0, message="m"), Problem(resource="b", index=None, message="n")))
    assert str(err) == "a[0]: m\nb: n"


@pytest.mark.parametrize(
    ("fields", "text"),
    [
        (
            {"name": "x", "order_id": 30, "loc": ("sources",)},
            "edge/inbound rule 'x' (order_id 30) sources: bad [rules[120]]",
        ),
        ({"name": "a\nb", "loc": ("sources", 0)}, "edge/inbound rule 'a\\nb' sources.0: bad [rules[120]]"),
        ({"order_id": 0}, "edge/inbound rule (order_id 0): bad [rules[120]]"),
        ({"order_id": 0, "scope": None}, "rule (order_id 0): bad [rules[120]]"),
        ({"name": "x", "resource": "addresses"}, "edge/inbound/addresses[120]: bad"),
        ({"name": "x", "index": None}, "edge/inbound rule 'x': bad"),
    ],
)
def test_rule_problem_names_the_rule(fields: dict, text: str) -> None:
    base = {"resource": "rules", "index": 120, "scope": "edge/inbound", "message": "bad"}
    assert str(Problem.model_validate({**base, **fields})) == text


def test_resource_and_source_decorators() -> None:
    @resource("rules", firewall="edge", policy="p")
    def rules(start: int, stop: int):
        yield from range(start, stop)

    @source
    def dc(stop: int):
        return rules(0, stop), rules(5, 7)

    assert rules(1, 3).extract().items == ((0, 1), (1, 2))
    src = dc(2)
    assert [r.extract().items for r in src.resources] == [((0, 0), (1, 1)), ((0, 5), (1, 6))]


DATA = {
    "addresses": [{"name": "a"}],
    "firewalls": [
        {
            "name": "edge",
            "services": [{"name": "s"}],
            "policies": [{"name": "inbound", "rules": [{"name": "r"}, {"name": "t"}]}, {"name": "empty", "rules": []}],
        }
    ],
}
YAML = """\
addresses:
  - name: a
firewalls:
  - name: edge
    services:
      - name: s
    policies:
      - name: inbound
        rules:
          - name: r
          - name: t
      - name: empty
        rules: []
"""
EXPECTED = [
    ("addresses", "global", ((0, {"name": "a"}),)),
    ("services", "edge", ((0, {"name": "s"}),)),
    ("rules", "edge/inbound", ((0, {"name": "r"}), (1, {"name": "t"}))),
    ("rules", "edge/empty", ()),
]


def test_nested_yaml_and_json_give_same_resources(tmp_path: Path) -> None:
    y = tmp_path / "p.yaml"
    y.write_text(YAML, encoding="utf-8")
    j = tmp_path / "p.json"
    j.write_text(json.dumps(DATA), encoding="utf-8")
    for src in (yaml_file(y), json_file(j), file_source(y), file_source(j)):
        assert [(r.name, r.scope, r.extract().items) for r in src.resources] == EXPECTED


def test_empty_file_gives_empty_source(tmp_path: Path) -> None:
    f = tmp_path / "e.yaml"
    f.write_text("", encoding="utf-8")
    assert yaml_file(f).resources == ()


def test_structural_problems_are_collected(tmp_path: Path) -> None:
    f = tmp_path / "p.json"
    f.write_text(
        json.dumps(
            {
                "nope": [],
                "rules": [],
                "groups": {},
                "firewalls": [
                    {"addresses": []},
                    5,
                    {"name": "edge", "rules": [], "bogus": 1, "services": "x"},
                    {"name": "e2", "policies": [{"rules": []}, {"name": "p", "extra": 1}, "x"]},
                    {"name": ""},
                ],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(LoadError) as info:
        json_file(f)
    assert {(p.loc, p.message) for p in info.value.problems if p.loc != ("firewalls", 4, "name")} == {
        (("nope",), "Unknown section"),
        (("rules",), "Rules belong in a policy"),
        (("groups",), "Section must be a list"),
        (("firewalls", 0, "name"), "Firewall needs a string name"),
        (("firewalls", 1), "Firewall must be a mapping"),
        (("firewalls", 2, "rules"), "Rules belong in a policy"),
        (("firewalls", 2, "bogus"), "Unknown section"),
        (("firewalls", 2, "services"), "Section must be a list"),
        (("firewalls", 3, "policies", 0, "name"), "Policy needs a string name"),
        (("firewalls", 3, "policies", 1, "extra"), "Unknown section"),
        (("firewalls", 3, "policies", 2), "Policy must be a mapping"),
    }
    (bad_name,) = (p for p in info.value.problems if p.loc == ("firewalls", 4, "name"))
    assert "at least 1" in bad_name.message
    assert all(p.resource == str(f) and p.index is None and p.scope is None for p in info.value.problems)


def test_top_level_must_be_mapping(tmp_path: Path) -> None:
    f = tmp_path / "p.json"
    f.write_text("[1]", encoding="utf-8")
    with pytest.raises(LoadError, match="Top level must be a mapping"):
        json_file(f)


def test_file_source_rejects_suffix(tmp_path: Path) -> None:
    with pytest.raises(LoadError, match="Unsupported"):
        file_source(tmp_path / "p.txt")


def test_csv_with_schema_and_converter(tmp_path: Path) -> None:
    f = tmp_path / "r.csv"
    f.write_text("name,port\na,80\nb,x\nc,443\n", encoding="utf-8")

    class Row(BaseModel):
        name: str
        port: int

    res = csv_file(f, "rules", schema=Row, firewall="edge", policy="in").add_map(
        lambda r: {"name": r.name, "ports": [r.port]}
    )
    assert res.scope == "edge/in"
    out = res.extract()
    assert out.items == ((0, {"name": "a", "ports": [80]}), (2, {"name": "c", "ports": [443]}))
    assert [(p.index, p.loc) for p in out.problems] == [(1, ("port",))]


@pytest.mark.parametrize(("reader", "name", "text"), [(yaml_file, "p.yaml", "a: [1"), (json_file, "p.json", '{"a": ')])
def test_malformed_file_raises_load_error(
    tmp_path: Path, reader: Callable[[Path], Source], name: str, text: str
) -> None:
    f = tmp_path / name
    f.write_text(text, encoding="utf-8")
    with pytest.raises(LoadError) as info:
        reader(f)
    (problem,) = info.value.problems
    assert problem.resource == str(f)
    assert problem.index is None
    assert problem.message


@pytest.mark.parametrize(
    ("value", "kind"),
    [
        ("2024-02-30", "timestamp"),
        ("!!timestamp x", "timestamp"),
        ("!!int x", "int"),
        ("!!float ''", "float"),
        ("!!bool maybe", "bool"),
        ("9" * 5000, "int"),
    ],
)
def test_yaml_value_that_cannot_be_built_is_a_problem(tmp_path: Path, value: str, kind: str) -> None:
    (message,) = _problems(yaml_file, tmp_path / "v.yaml", f"addresses:\n  - name: {value}\n")
    assert message.startswith(f"not a valid {kind}")
    assert "line 2, column 11" in message


def test_json_number_too_long_is_a_problem(tmp_path: Path) -> None:
    (message,) = _problems(json_file, tmp_path / "n.json", f"[{'9' * 5000}]")
    assert "4300 digits" in message


def test_generator_errors_become_one_problem() -> None:
    def gen() -> Iterator[object]:
        yield 1
        yield 2
        raise FileNotFoundError(2, "No such file or directory", "hosts.csv")

    out = Resource("addresses", gen).extract()
    assert out.items == ((0, 1), (1, 2))
    (problem,) = out.problems
    assert problem.index is None
    assert str(problem) == "global/addresses: [Errno 2] No such file or directory: 'hosts.csv'"


def test_generator_bugs_propagate() -> None:
    def gen() -> Iterator[object]:
        raise RuntimeError
        yield

    with pytest.raises(RuntimeError):
        Resource("addresses", gen).extract()


def test_missing_csv_is_a_problem(tmp_path: Path) -> None:
    out = csv_file(tmp_path / "nope.csv", "addresses").extract()
    assert out.items == ()
    assert "No such file or directory" in str(out.problems[0])


def test_csv_rows_in_a_resource(tmp_path: Path) -> None:
    """Rows come as ``csv_file`` gives them; the file is only opened once the resource is extracted."""
    f = tmp_path / "r.csv"
    res = Resource("addresses", lambda: (row["ip"] for row in csv_rows(f, delimiter=";")))
    assert "No such file or directory" in str(res.extract().problems[0])
    f.write_text("\ufeffname;ip\na;10.0.0.1\nb;\n", encoding="utf-8")
    assert res.extract().items == ((0, "10.0.0.1"), (1, ""))
    assert tuple(csv_rows(f, delimiter=";")) == tuple(
        row for _, row in csv_file(f, "addresses", delimiter=";").extract().items
    )


UNEVEN = 'name,ip\na,10.0.0.1\nb\n\nc,10.0.0.3,x\n"d\ne",10.0.0.4\n'


@pytest.mark.parametrize("with_schema", [False, True])
def test_csv_file_reports_every_uneven_row(tmp_path: Path, with_schema: bool) -> None:
    """Short and long rows are problems of their own, even with a schema that would ignore extra cells."""

    class Row(BaseModel):
        name: str
        ip: str | None = None

    f = tmp_path / "r.csv"
    f.write_text(UNEVEN, encoding="utf-8")
    out = csv_file(f, "addresses", schema=Row if with_schema else None).extract()
    assert [index for index, _ in out.items] == [0, 3]
    assert [str(p) for p in out.problems] == [
        "global/addresses[1]: line 3 has 1 cell, the header has 2",
        "global/addresses[2]: line 5 has 3 cells, the header has 2",
    ]


def test_csv_rows_stops_at_an_uneven_row(tmp_path: Path) -> None:
    f = tmp_path / "r.csv"
    f.write_text(UNEVEN, encoding="utf-8")
    out = Resource("addresses", lambda: csv_rows(f)).extract()
    assert out.items == ((0, {"name": "a", "ip": "10.0.0.1"}),)
    assert [str(p) for p in out.problems] == ["global/addresses: line 3 has 1 cell, the header has 2"]


@pytest.mark.parametrize("text", ["", "name,ip\n"])
def test_csv_without_rows(tmp_path: Path, text: str) -> None:
    f = tmp_path / "r.csv"
    f.write_text(text, encoding="utf-8")
    assert csv_file(f, "addresses").extract() == ((), ())


def test_csv_error_is_a_problem(tmp_path: Path) -> None:
    f = tmp_path / "r.csv"
    f.write_text("a\n" + "x" * 200_000 + "\n", encoding="utf-8")
    out = csv_file(f, "addresses").extract()
    assert [p.index for p in out.problems] == [None]
    assert "field larger than field limit" in out.problems[0].message


def test_key_error_names_the_key() -> None:
    def need_ip(item: dict[str, str]) -> str:
        return item["ip"]

    out = make([{"ip": "x"}, {}]).add_map(need_ip).extract()
    assert str(out.problems[0]) == "edge/inbound/rules[1]: missing key 'ip'"

    def gen() -> Iterator[object]:
        raise KeyError("ip")
        yield

    assert str(Resource("addresses", gen).extract().problems[0]) == "global/addresses: missing key 'ip'"


def test_csv_delimiter_and_bom(tmp_path: Path) -> None:
    f = tmp_path / "x.csv"
    f.write_bytes("﻿Name;Address\nweb;10.0.0.1\n".encode())
    assert csv_file(f, "addresses", delimiter=";").extract().items == ((0, {"Name": "web", "Address": "10.0.0.1"}),)
    f.write_text("Name\ncafé\n", encoding="latin-1")
    assert csv_file(f, "addresses", encoding="latin-1").extract().items == ((0, {"Name": "café"}),)


def test_scoped_returns_new_resource_and_keeps_the_rest() -> None:
    base = Resource("rules", lambda: [1], Positive, (str,), firewall="a", policy="p").reads(Path("x.csv"))
    new = base.scoped(firewall="edge", policy="in")
    assert (new.scope, base.scope) == ("edge/in", "a/p")
    assert (new.fn, new.schema, new.maps, new.paths) == (base.fn, base.schema, base.maps, base.paths)
    assert Resource("addresses", list, firewall="edge").scoped().scope == "global"


def test_unscoped_rules_can_be_scoped_later() -> None:
    @resource("rules")
    def rules(n: int):
        yield n

    assert rules(1).scope_problem() is not None
    fixed = rules(1).scoped(firewall="edge", policy="in")
    assert fixed.scope_problem() is None
    assert fixed.extract().items == ((0, 1),)
    assert fixed.scoped(policy=None).scope_problem() is not None


def test_reads_adds_paths_and_source_unions_them(tmp_path: Path) -> None:
    a, b = tmp_path / "a.csv", tmp_path / "b.csv"
    res = make([]).reads(a).reads(b, a)
    assert res.paths == (a, b)
    assert res.add_map(str).scoped(firewall="x", policy="y").paths == (a, b)
    other = csv_file(b, "addresses")
    assert other.paths == (b,)
    assert Source((res, other, make([]))).paths == (a, b)


def _problems(reader: Callable[[Path], Source], path: Path, text: str | bytes) -> list[str]:
    if isinstance(text, bytes):
        path.write_bytes(text)
    else:
        path.write_text(text, encoding="utf-8")
    with pytest.raises(LoadError) as info:
        reader(path)
    assert all(p.resource == str(path) and p.index is None for p in info.value.problems)
    return [str(p).removeprefix(f"{path}: ") for p in info.value.problems]


def test_duplicate_yaml_keys_are_problems(tmp_path: Path) -> None:
    text = """\
firewalls:
  - name: edge
    policies:
      - name: p
        rules: []
        rules: []
yes: 1
true: 2
"""
    assert _problems(yaml_file, tmp_path / "p.yaml", text) == [
        "line 6: duplicate key 'rules'",
        "line 8: duplicate key 'true'",
    ]


def test_duplicate_json_keys_are_problems(tmp_path: Path) -> None:
    text = '{"firewalls": [{"name": "edge", "policies": [{"name": "p", "rules": [], "rules": []}]}]}'
    assert _problems(json_file, tmp_path / "p.json", text) == ["duplicate key 'rules'"]


def test_merge_key_override_still_loads(tmp_path: Path) -> None:
    f = tmp_path / "p.yaml"
    f.write_text(
        "addresses:\n  - &b {name: a, values: [10.0.0.0/8]}\n  - <<: *b\n    name: b\n  - {<<: *b, name: c}\n",
        encoding="utf-8",
    )
    [res] = yaml_file(f).resources
    assert [item for _, item in res.extract().items] == [{"name": n, "values": ["10.0.0.0/8"]} for n in "abc"]


@pytest.mark.parametrize(("reader", "name"), [(yaml_file, "p.yaml"), (json_file, "p.json")])
def test_unreadable_file_is_a_problem(tmp_path: Path, reader: Callable[[Path], Source], name: str) -> None:
    [message] = _problems(reader, tmp_path / name, b"\xff\xfe")
    assert "can't decode" in message
    with pytest.raises(LoadError):
        reader(tmp_path / f"missing-{name}")


def test_repeated_firewall_and_policy_in_one_file(tmp_path: Path) -> None:
    text = "firewalls:\n  - name: edge\n    policies: [{name: p}, {name: p}]\n  - name: edge\n"
    assert _problems(yaml_file, tmp_path / "p.yaml", text) == [
        "firewalls.0.policies.1.name: duplicate policy 'p'",
        "firewalls.1.name: duplicate firewall 'edge'",
    ]


def test_empty_firewalls_and_policies_are_kept(tmp_path: Path) -> None:
    f = tmp_path / "p.yaml"
    f.write_text(
        "firewalls:\n  - name: bare\n  - name: none\n    policies: []\n  - name: edge\n    policies: [{name: p}]\n",
        encoding="utf-8",
    )
    inv = Pipeline().load(yaml_file(f))
    assert [(fw.name, [(p.name, p.rules) for p in fw.policies]) for fw in inv.firewalls] == [
        ("bare", []),
        ("none", []),
        ("edge", [("p", ())]),
    ]


def test_same_firewall_in_two_files_merges(tmp_path: Path) -> None:
    a, b = tmp_path / "a.yaml", tmp_path / "b.yaml"
    a.write_text("firewalls:\n  - name: edge\n    policies: [{name: p}]\n", encoding="utf-8")
    b.write_text("firewalls:\n  - name: edge\n    policies: [{name: p}, {name: q}]\n", encoding="utf-8")
    [fw] = Pipeline().load(yaml_file(a), yaml_file(b)).firewalls
    assert [p.name for p in fw.policies] == ["p", "q"]


def test_duplicate_keys_in_merge_only_sources_are_problems(tmp_path: Path) -> None:
    inline = "a:\n  <<: {x: 1, x: 2}\n  y: 1\n"
    assert _problems(yaml_file, tmp_path / "i.yaml", inline) == ["line 2: duplicate key 'x'"]
    listed = "a:\n  <<: [{x: 1, x: 2}]\n"
    assert _problems(yaml_file, tmp_path / "l.yaml", listed) == ["line 2: duplicate key 'x'"]
    anchored = "base: &b\n  x: 1\n  x: 2\na:\n  <<: *b\n"
    assert _problems(yaml_file, tmp_path / "a.yaml", anchored) == ["line 3: duplicate key 'x'"]


def test_deeply_nested_files_are_problems(tmp_path: Path) -> None:
    # Deeper than any Python's JSON limit; 3.15 parses about 130,000 levels.
    deep = 1_000_000
    assert _problems(yaml_file, tmp_path / "d.yaml", "b: " + "[" * deep + "]" * deep) == ["nested too deeply"]
    assert _problems(json_file, tmp_path / "d.json", "[" * deep + "]" * deep) == ["nested too deeply"]


def test_default_action_on_resources() -> None:
    @resource("rules", firewall="edge", policy="p", default_action="accept")
    def rules():
        yield 1

    assert rules().default_action == "accept"
    assert make([]).default_action is None
    kept = rules().scoped(firewall="a", policy="b")
    assert kept.default_action == "accept"
    assert rules().scoped(default_action="unknown").default_action == "unknown"
    assert make([]).scoped(default_action="deny").default_action == "deny"
    for res in (
        Resource("addresses", list, default_action="deny"),
        Resource("addresses", list, firewall="edge", default_action="deny"),
    ):
        assert res.scope_problem() is not None


def test_csv_file_passes_the_default_action_on(tmp_path: Path) -> None:
    f = tmp_path / "r.csv"
    f.write_text("name\na\n", encoding="utf-8")
    res = csv_file(f, "rules", firewall="edge", policy="in", default_action="accept")
    assert res.default_action == "accept"
    assert csv_file(f, "rules", firewall="edge", policy="in").default_action is None


def test_default_action_is_read_from_files(tmp_path: Path) -> None:
    text = "firewalls:\n  - name: e\n    policies:\n      - {name: p, default_action: accept}\n      - {name: q}\n"
    f = tmp_path / "p.yaml"
    f.write_text(text, encoding="utf-8")
    assert [(r.scope, r.default_action) for r in yaml_file(f).resources] == [("e/p", "accept"), ("e/q", None)]
    j = tmp_path / "p.json"
    j.write_text(json.dumps({"firewalls": [{"name": "e", "policies": [{"name": "p", "default_action": "unknown"}]}]}))
    [res] = json_file(j).resources
    assert res.default_action == "unknown"


@pytest.mark.parametrize("value", ["maybe", "ACCEPT", "null", "1", "[accept]"])
def test_bad_default_action_is_a_problem(tmp_path: Path, value: str) -> None:
    text = f"firewalls:\n  - name: e\n    policies:\n      - {{name: p, default_action: {value}}}\n"
    [problem] = _problems(yaml_file, tmp_path / "p.yaml", text)
    assert problem.startswith("firewalls.0.policies.0.default_action: Input should be 'accept', 'deny' or 'unknown'")
