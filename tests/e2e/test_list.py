"""Test the list commands, which read a loaded workspace."""

from __future__ import annotations

import io
from typing import TYPE_CHECKING

from rich.console import Console

from fireman import model as m
from fireman.main import cli
from fireman.report import to_rules_table

if TYPE_CHECKING:
    from pathlib import Path

    from click.testing import CliRunner

YAML = """\
addresses:
  - {name: lan, values: [10.0.0.0/8]}
firewalls:
  - name: edge
    policies:
      - name: inbound
        rules:
          - {order_id: 1, name: wide, action: accept, sources: [any], destinations: [any], services: [any]}
          - {order_id: 2, name: narrow, action: deny, sources: [lan], destinations: [any], services: [any]}
      - name: outbound
        rules:
          - {order_id: 1, name: out, action: accept, sources: [lan], destinations: [any], services: [any]}
  - name: dmz
    policies:
      - name: web
        default_action: accept
        rules:
          - {order_id: 1, name: http, action: accept, sources: [any], destinations: [any], services: [any]}
"""


def test_list_firewalls_and_policies(cli_runner: CliRunner, tmp_path: Path):
    """Firewalls show their policy and rule counts; policies show one row each."""
    path = tmp_path / "p.yaml"
    path.write_text(YAML, encoding="utf-8")
    assert cli_runner.invoke(cli, ["load", str(path)]).exit_code == 0

    firewalls = cli_runner.invoke(cli, ["list", "firewalls"])
    assert firewalls.exit_code == 0, firewalls.output
    edge = next(line for line in firewalls.output.splitlines() if "edge" in line)
    assert edge.split() == ["│", "edge", "│", "2", "│", "3", "│"]
    dmz = next(line for line in firewalls.output.splitlines() if "dmz" in line)
    assert dmz.split() == ["│", "dmz", "│", "1", "│", "1", "│"]

    policies = cli_runner.invoke(cli, ["list", "policies"])
    assert policies.exit_code == 0, policies.output
    rows = [line.split("│")[1:-1] for line in policies.output.splitlines() if "│" in line]
    cells = [[c.strip() for c in row] for row in rows]
    assert [c for c in cells if c[0] in ("edge", "dmz")] == [
        ["edge", "inbound", "2", "deny"],
        ["edge", "outbound", "1", "deny"],
        ["dmz", "web", "1", "accept"],
    ]


def test_list_unknown_workspace(cli_runner: CliRunner):
    """Listing a workspace that was never loaded exits 2 and says so."""
    for command in ("firewalls", "policies"):
        result = cli_runner.invoke(cli, ["list", command, "--name", "lab"])
        assert result.exit_code == 2
        assert "no workspace 'lab'" in result.output


EXPAND_YAML = """\
addresses:
  - {name: lan, values: [10.0.0.0/8]}
services:
  - name: web
    entries: [{protocol: 6, ports: [80, 80]}]
firewalls:
  - name: edge
    policies:
      - name: inbound
        rules:
          - order_id: 2
            action: deny
            sources: [lan]
            source_negate: true
            destinations: [any]
            services: [{protocol: 6, ports: [443, 443], source_ports: [53, 53]}]
          - {order_id: 1, name: web, action: accept, sources: [any], destinations: [any], services: [web]}
"""


def _rows(output: str) -> list[list[str]]:
    """Table body rows of a rich table, cells stripped, header rows included."""
    return [[c.strip() for c in line.split("│")[1:-1]] for line in output.splitlines() if "│" in line]


def test_list_rules_names_only(cli_runner: CliRunner, tmp_path: Path):
    """Rules list in order_id order with their names; a rule without a name leaves the cell empty."""
    path = tmp_path / "p.yaml"
    path.write_text(YAML, encoding="utf-8")
    assert cli_runner.invoke(cli, ["load", str(path)]).exit_code == 0

    result = cli_runner.invoke(cli, ["list", "rules", "--firewall", "edge", "--policy", "inbound"])
    assert result.exit_code == 0, result.output
    assert [row for row in _rows(result.output) if row[0].isdigit()] == [["1", "wide"], ["2", "narrow"]]
    assert "warning" not in result.output


def test_list_rules_expand(cli_runner: CliRunner, tmp_path: Path):
    """Expanded rules show action and matches; negation prefixes the cell and an entry renders as protocol and ports."""
    path = tmp_path / "p.yaml"
    path.write_text(EXPAND_YAML, encoding="utf-8")
    assert cli_runner.invoke(cli, ["load", str(path)]).exit_code == 0

    result = cli_runner.invoke(cli, ["list", "rules", "--firewall", "edge", "--policy", "inbound", "--expand"])
    assert result.exit_code == 0, result.output
    body = [row for row in _rows(result.output) if row[0].isdigit()]
    assert body == [
        ["1", "web", "accept", "any", "any", "web"],
        ["2", "", "deny", "not lan", "any", "tcp 443 sport 53"],
    ]


def test_list_rules_unknown_firewall_or_policy(cli_runner: CliRunner, tmp_path: Path):
    """An unknown firewall or policy name is a usage error, exit 2."""
    path = tmp_path / "p.yaml"
    path.write_text(YAML, encoding="utf-8")
    assert cli_runner.invoke(cli, ["load", str(path)]).exit_code == 0

    unknown_firewall = cli_runner.invoke(cli, ["list", "rules", "--firewall", "x", "--policy", "inbound"])
    assert unknown_firewall.exit_code == 2
    assert "unknown firewall 'x'" in unknown_firewall.output

    unknown_policy = cli_runner.invoke(cli, ["list", "rules", "--firewall", "edge", "--policy", "x"])
    assert unknown_policy.exit_code == 2
    assert "unknown policy 'x' in firewall 'edge'" in unknown_policy.output


def test_rules_table_colors_action_and_negation():
    """Forced colour marks accept blue, deny orange and a negated list yellow; names print verbatim."""
    policy = m.Policy.model_validate(
        {
            "name": "p",
            "rules": [
                {
                    "order_id": 1,
                    "name": "[x]",
                    "action": "accept",
                    "sources": ["any"],
                    "destinations": ["any"],
                    "services": ["any"],
                },
                {
                    "order_id": 2,
                    "action": "deny",
                    "sources": ["10.0.0.0/8"],
                    "destinations": ["any"],
                    "services": ["any"],
                    "source_negate": True,
                },
            ],
        }
    )
    buffer = io.StringIO()
    console = Console(file=buffer, force_terminal=True, color_system="256", width=160)
    console.print(to_rules_table("edge", policy, expand=True))
    output = buffer.getvalue()
    assert "[x]" in output
    assert "\x1b[38;5;33maccept" in output
    assert "\x1b[38;5;214mdeny" in output
    assert "\x1b[33mnot " in output


def test_rules_table_folds_long_values():
    """A value wider than its column wraps onto the next lines instead of being cut with an ellipsis."""
    name = "a-very-long-rule-name-with-no-spaces-to-break-on"
    policy = m.Policy.model_validate(
        {
            "name": "p",
            "rules": [
                {
                    "order_id": 1,
                    "name": name,
                    "action": "accept",
                    "sources": ["any"],
                    "destinations": ["any"],
                    "services": ["any"],
                }
            ],
        }
    )
    buffer = io.StringIO()
    Console(file=buffer, width=60).print(to_rules_table("edge", policy, expand=True))
    output = buffer.getvalue()
    assert "…" not in output
    body = output.split("┡", 1)[1]
    names = [row[1] for row in _rows(body)]
    assert len(names) > 1
    assert "".join(names) == name


def test_rules_table_one_match_per_line():
    """Each source, destination and service sits on its own line, so a list never wraps mid-way between items."""
    policy = m.Policy.model_validate(
        {
            "name": "p",
            "rules": [
                {
                    "order_id": 1,
                    "action": "accept",
                    "sources": ["10.0.0.0/8", "192.168.0.0/16"],
                    "source_negate": True,
                    "destinations": ["any"],
                    "services": ["any"],
                }
            ],
        }
    )
    buffer = io.StringIO()
    Console(file=buffer, width=160).print(to_rules_table("edge", policy, expand=True))
    sources = [row[3] for row in _rows(buffer.getvalue()) if row[0] in ("1", "")]
    assert sources == ["not 10.0.0.0/8,", "192.168.0.0/16"]
