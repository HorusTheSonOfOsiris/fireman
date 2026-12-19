"""Test rendering findings as JSON, YAML and a rich table."""

import io
import json

import pytest
import yaml
from rich.console import Console

from fireman import FormattedTraffic
from fireman.model import (
    Anomaly,
    Coverage,
    CoveredRequest,
    Decision,
    Finding,
    Insert,
    PlacedRequest,
    Placement,
    PolicyFindings,
    RuleId,
    Widen,
)
from fireman.report import (
    label,
    to_covered_table,
    to_json,
    to_place_table,
    to_table,
    to_yaml,
)


def ID(order_id: int) -> dict:
    """An unnamed rule id as plain data."""
    return {"order_id": order_id, "name": None}


REPORT = (
    PolicyFindings(
        firewall="edge",
        policy="inbound",
        findings=(
            Finding(
                rule=RuleId(order_id=3), anomaly=Anomaly.SHADOWED, related=(RuleId(order_id=1), RuleId(order_id=2))
            ),
            Finding(rule=RuleId(order_id=7, name="dmz-out"), anomaly=Anomaly.REDUNDANT, related=(RuleId(order_id=9),)),
        ),
    ),
    PolicyFindings(firewall="dc", policy="out", findings=()),
)
PLAIN = [
    {
        "firewall": "edge",
        "policy": "inbound",
        "findings": [
            {"rule": {"order_id": 3, "name": None}, "anomaly": "shadowed", "related": [ID(1), ID(2)]},
            {"rule": {"order_id": 7, "name": "dmz-out"}, "anomaly": "redundant", "related": [ID(9)]},
        ],
        "cached": False,
    },
    {"firewall": "dc", "policy": "out", "findings": [], "cached": False},
]


@pytest.mark.parametrize(("render", "parse"), [(to_json, json.loads), (to_yaml, yaml.safe_load)])
def test_dump_round_trips(render, parse):
    """JSON and YAML parse back to plain data, an empty report to an empty list."""
    assert parse(render(REPORT)) == PLAIN
    assert parse(render(())) == []


def test_table_rows():
    """Each finding is a row with its firewall and policy, related rules one per line."""
    console = Console(record=True, width=120)
    console.print(to_table(REPORT))
    text = console.export_text()
    assert "edge" in text
    assert "order_id 1," in text
    assert "order_id 1, order_id 2" not in text
    assert "dmz-out" in text
    assert "redundant" in text
    assert "dc" not in text


PLACED = (
    PlacedRequest(
        name="web",
        placement=Placement(
            action="accept",
            granted=(),
            missing=(Decision(rule=RuleId(), traffic=()),),
            options=(
                Insert(after=None, before=RuleId(order_id=20), overrides=(RuleId(order_id=10),), left=()),
                Insert(after=RuleId(order_id=20), before=None, overrides=(), left=()),
                Widen(rule=RuleId(order_id=30, name="web-in"), overrides=(), left=()),
            ),
        ),
    ),
)


def test_place_table():
    """Each option is a row under its request, with the rules it overrides."""
    console = Console(record=True, width=160)
    console.print(to_place_table(PLACED))
    text = console.export_text()
    assert "web" in text
    assert "insert after top, before order_id 20" in text
    assert "widen web-in (order_id 30)" in text
    assert "default action" in text
    assert "insert after order_id 20, before end" in text


def test_covered_table_and_dump():
    """The table shows covered or not with the deciding rules; JSON keeps the nested coverage."""
    rows = (FormattedTraffic(("10.0.0.0/8",), ("0.0.0.0/0",), ("tcp 80",)),)
    coverage = Coverage(
        action="accept",
        covered=False,
        granted=(Decision(rule=RuleId(order_id=2), traffic=rows),),
        missing=(Decision(rule=None, traffic=rows),),
    )
    report = (CoveredRequest(name=None, coverage=coverage),)
    console = Console(record=True, width=120)
    console.print(to_covered_table(report))
    text = console.export_text()
    assert "undecided" in text
    assert "no" in text
    assert "undecided" in text
    [entry] = json.loads(to_json(report))
    assert entry["name"] is None
    assert entry["coverage"]["missing"][0]["rule"] is None


@pytest.mark.parametrize(
    ("rule", "text"),
    [
        (None, "undecided (default action unknown)"),
        (RuleId(), "default action"),
        (RuleId(order_id=20), "order_id 20"),
        (RuleId(order_id=20, name="web-in"), "web-in (order_id 20)"),
    ],
)
def test_label(rule: RuleId | None, text: str) -> None:
    assert label(rule) == text


def test_table_colours_each_anomaly():
    """Every anomaly gets a style of its own."""
    report = (
        PolicyFindings(
            firewall="edge",
            policy="inbound",
            findings=tuple(Finding(rule=RuleId(order_id=i), anomaly=a, related=()) for i, a in enumerate(Anomaly, 1)),
        ),
    )
    buffer = io.StringIO()
    Console(file=buffer, force_terminal=True, color_system="256", width=120).print(to_table(report))
    output = buffer.getvalue()
    codes = {a: output.split(a.value)[0].rsplit("\x1b[", 1)[1] for a in Anomaly}
    assert len(set(codes.values())) == len(Anomaly)
