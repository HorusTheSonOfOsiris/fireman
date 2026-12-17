"""Test the main cli tool."""

from __future__ import annotations

import json
import tomllib
from typing import TYPE_CHECKING

import pytest
import yaml

from fireman.main import cli

if TYPE_CHECKING:
    from pathlib import Path

    import pytest
from click.testing import CliRunner


def test_smoke_cli(cli_runner: CliRunner):
    """Smoke test the cli."""

    result = cli_runner.invoke(cli, ["--help"])
    assert result.exit_code == 0
    assert "Fireman: firewall modelling and analysis." in result.output
    assert "--version" in result.output


def test_cli_version(cli_runner: CliRunner, pytestconfig: pytest.Config):
    """Test to check the cli version."""
    file = pytestconfig.rootpath / "pyproject.toml"
    toml_version = tomllib.loads(file.read_text())["project"]["version"]
    result = cli_runner.invoke(cli, ["--version"], prog_name="fireman")
    assert result.exit_code == 0
    assert result.output == f"fireman, version {toml_version}\n"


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
"""

SOURCE = """\
from pathlib import Path

from fireman import csv_file, source


def to_rule(row):
    return {
        "order_id": int(row["id"]),
        "name": row["name"],
        "action": row["action"],
        "sources": [row["src"]],
        "destinations": ["any"],
        "services": ["any"],
    }


@source
def dc():
    yield csv_file(Path(__file__).with_name("rules.csv"), "rules", firewall="dc", policy="out").add_map(to_rule)
"""


BAD_YAML = """\
addresses:
  - {name: lan, values: [10.0.0.0/33]}
firewalls:
  - name: edge
    policies:
      - name: inbound
        rules:
          - {order_id: 20, name: "[red]b", action: nope, sources: [any], destinations: [any], services: [any]}
          - {order_id: 10, name: web, action: nope, sources: [any], destinations: [any], services: [any]}
"""

CROSS_YAML = YAML.replace("sources: [lan]", "sources: [ghost]")


def test_load_problems_table(cli_runner: CliRunner, tmp_path: Path):
    """Problems go to stderr as a table sorted by scope then order_id, names verbatim; stdout stays empty."""
    path = tmp_path / "p.yaml"
    path.write_text(BAD_YAML, encoding="utf-8")
    result = cli_runner.invoke(cli, ["load", str(path)], env={"COLUMNS": "200"})
    assert result.exit_code == 1
    assert result.stdout == ""
    lines = result.stderr.splitlines()
    assert lines[-1] == "3 problems; nothing was loaded."
    rows = [line for line in lines if line.startswith("│")]
    assert "web (order_id 10)" in rows[0]
    assert "[red]b (order_id 20)" in rows[1]
    cells = [cell.strip() for cell in rows[2].split("│")[1:4]]
    assert cells == ["global", "address", "lan"]


@pytest.mark.parametrize("fmt", ["json", "yaml"])
def test_load_problems_machine_readable(cli_runner: CliRunner, tmp_path: Path, fmt: str):
    """JSON and YAML put the problems on stdout in the order found, and no table on stderr."""
    path = tmp_path / "p.yaml"
    path.write_text(CROSS_YAML, encoding="utf-8")
    result = cli_runner.invoke(cli, ["load", "--format", fmt, str(path)])
    assert result.exit_code == 1
    assert "┃" not in result.stderr
    found = json.loads(result.stdout) if fmt == "json" else yaml.safe_load(result.stdout)
    [problem] = found
    assert problem["resource"] == "rules"
    assert problem["index"] is None
    assert problem["loc"] == ["sources"]
    assert (problem["order_id"], problem["name"], problem["scope"]) == (2, "narrow", "edge/inbound")
    assert problem["message"] == "unknown address name or invalid address 'ghost'"


def test_load_json_success_is_empty_list(cli_runner: CliRunner, tmp_path: Path):
    """On success stdout is ``[]`` and the summary moves to stderr."""
    path = tmp_path / "p.yaml"
    path.write_text(YAML, encoding="utf-8")
    result = cli_runner.invoke(cli, ["load", "--format", "json", str(path)])
    assert result.exit_code == 0
    assert json.loads(result.stdout) == []
    assert result.stderr.startswith("Loaded workspace")


def _load(cli_runner: CliRunner, tmp_path: Path, text: str = YAML, *extra: str) -> Path:
    """Write ``text`` to p.yaml and load it, returning the path."""
    path = tmp_path / "p.yaml"
    path.write_text(text, encoding="utf-8")
    result = cli_runner.invoke(cli, ["load", str(path), *extra])
    assert result.exit_code == 0, result.output
    return path


def test_load_classify_json(cli_runner: CliRunner, tmp_path: Path):
    """A loaded YAML file is classified and rendered as JSON."""
    path = tmp_path / "p.yaml"
    path.write_text(YAML, encoding="utf-8")
    loaded = cli_runner.invoke(cli, ["load", str(path)])
    assert loaded.output == "Loaded workspace 'default': 1 firewalls, 1 policies, 2 rules, 1 objects.\n"
    result = cli_runner.invoke(cli, ["classify", "--format", "json"])
    assert result.exit_code == 0
    [entry] = json.loads(result.stdout)
    assert (entry["firewall"], entry["policy"]) == ("edge", "inbound")
    assert entry["findings"] == [
        {
            "rule": {"order_id": 2, "name": "narrow"},
            "anomaly": "shadowed",
            "related": [{"order_id": 1, "name": "wide"}],
        }
    ]


def test_load_source(cli_runner: CliRunner, tmp_path: Path):
    """A --source function is loaded, and editing its python file makes the workspace stale."""
    (tmp_path / "rules.csv").write_text("id,name,action,src\n1,a,accept,any\n2,b,deny,any\n", encoding="utf-8")
    module = tmp_path / "src_mod.py"
    module.write_text(SOURCE, encoding="utf-8")
    assert cli_runner.invoke(cli, ["load", "--source", "src_mod.dc"]).exit_code == 0
    result = cli_runner.invoke(cli, ["classify"])
    assert result.exit_code == 0
    assert "shadowed" in result.output
    assert "warning" not in result.output
    module.write_text(SOURCE + "\n", encoding="utf-8")
    stale = cli_runner.invoke(cli, ["classify"])
    assert stale.exit_code == 0
    assert str(module.resolve()) in stale.output


def test_load_bad_input(cli_runner: CliRunner, tmp_path: Path):
    """Problems are printed without a traceback, exit 1, and nothing is stored."""
    path = tmp_path / "bad.yaml"
    path.write_text("nonsense: []\n", encoding="utf-8")
    result = cli_runner.invoke(cli, ["load", str(path)])
    assert result.exit_code == 1
    assert "Unknown section" in result.output
    assert cli_runner.invoke(cli, ["classify"]).exit_code == 2


def test_load_firewall_named_global(cli_runner: CliRunner, tmp_path: Path):
    """``global`` is the global scope's label, so a firewall cannot take it."""
    path = tmp_path / "p.yaml"
    path.write_text(YAML.replace("name: edge", "name: global"), encoding="utf-8")
    result = cli_runner.invoke(cli, ["load", "--format", "json", str(path)])
    assert result.exit_code == 1
    [problem] = json.loads(result.stdout)
    assert (problem["scope"], problem["resource"]) == ("global", "inventory")
    assert problem["message"] == "firewall name 'global' is reserved"
    assert cli_runner.invoke(cli, ["load", str(path)]).stderr.endswith("\n1 problem; nothing was loaded.\n")


def test_load_needs_input(cli_runner: CliRunner):
    """Giving no file and no source is a usage error."""
    result = cli_runner.invoke(cli, ["load"])
    assert result.exit_code == 2
    assert "at least one file" in result.output


def test_load_bad_name(cli_runner: CliRunner, tmp_path: Path):
    """An invalid workspace name is a usage error, not a traceback."""
    path = tmp_path / "p.yaml"
    path.write_text(YAML, encoding="utf-8")
    result = cli_runner.invoke(cli, ["load", str(path), "--name", ""])
    assert result.exit_code == 2
    assert "--name" in result.output
    result = cli_runner.invoke(cli, ["load", str(path), "--name", " x"])
    assert result.exit_code == 2
    assert "'--name': name must not start or end with whitespace" in result.output


def test_load_replaces_workspace(cli_runner: CliRunner, tmp_path: Path):
    """Loading a name again replaces what was there."""
    path = _load(cli_runner, tmp_path)
    path.write_text(YAML.replace("action: deny", "action: accept"), encoding="utf-8")
    assert cli_runner.invoke(cli, ["load", str(path)]).exit_code == 0
    result = cli_runner.invoke(cli, ["classify", "--format", "json"])
    assert "warning" not in result.output
    assert json.loads(result.stdout)[0]["findings"][0]["anomaly"] == "redundant"


def test_stale_warning(cli_runner: CliRunner, tmp_path: Path):
    """Editing a loaded file warns on stderr and still reports."""
    path = _load(cli_runner, tmp_path)
    path.write_text(YAML + "\n", encoding="utf-8")
    result = cli_runner.invoke(cli, ["usage", "lan", "--format", "json"])
    assert result.exit_code == 0
    assert "sources changed since load" in result.output
    assert str(path.resolve()) in result.output


def test_no_workspace(cli_runner: CliRunner):
    """Commands without a loaded workspace exit 2 with a hint."""
    for args in (["classify"], ["usage", "lan"]):
        result = cli_runner.invoke(cli, args)
        assert result.exit_code == 2
        assert "no workspace 'default'; run `fireman load` first" in result.output


def test_bdd_nodes_must_be_positive(cli_runner: CliRunner, tmp_path: Path):
    """A non-positive BDD size is a usage error."""
    _load(cli_runner, tmp_path)
    result = cli_runner.invoke(cli, ["--bdd-nodes", "0", "classify"])
    assert result.exit_code == 2


def test_bdd_out_of_nodes(cli_runner: CliRunner, tmp_path: Path):
    """Running out of BDD nodes exits 1 with a hint instead of a traceback."""
    _load(cli_runner, tmp_path)
    result = cli_runner.invoke(cli, ["--bdd-nodes", "1", "classify", "--no-cache"])
    assert result.exit_code == 1
    assert "raise --bdd-nodes" in result.output


def test_load_fqdn_without_addresses(cli_runner: CliRunner, tmp_path: Path):
    """An FQDN with no addresses, missing or empty, is a load problem."""
    path = tmp_path / "p.yaml"
    path.write_text(
        "fqdns:\n  - {name: a, fqdn: a.example.com}\n  - {name: b, fqdn: b.example.com, addresses: []}\n",
        encoding="utf-8",
    )
    result = cli_runner.invoke(cli, ["load", "--format", "json", str(path)])
    assert result.exit_code == 1
    first, second = json.loads(result.stdout)
    assert (first["index"], first["loc"], first["message"]) == (0, ["addresses"], "Field required")
    assert (second["index"], second["loc"]) == (1, ["addresses"])
    assert "at least 1 item" in second["message"]


def test_classify_cache(cli_runner: CliRunner, tmp_path: Path):
    """Repeat runs give the same findings; `cached` and the stderr line say what came from the store."""
    _load(cli_runner, tmp_path)
    args = ["classify", "--format", "json"]
    first = cli_runner.invoke(cli, args)
    second = cli_runner.invoke(cli, args)
    forced = cli_runner.invoke(cli, [*args, "--no-cache"])
    assert (tmp_path / ".fireman" / "fireman.db").is_file()
    assert first.exit_code == second.exit_code == forced.exit_code == 0
    runs = [json.loads(r.stdout) for r in (first, second, forced)]
    assert [{e["cached"] for e in run} for run in runs] == [{False}, {True}, {False}]
    assert [[{**e, "cached": False} for e in run] for run in runs[:2]] == [runs[0], runs[0]]
    total = len({e["firewall"] for e in runs[0]})
    assert [r.stderr.strip() for r in (first, second, forced)] == [
        f"0 of {total} firewall from cache",
        f"{total} of {total} firewall from cache",
        f"0 of {total} firewall from cache",
    ]


def test_classify_cache_counts_every_firewall(cli_runner: CliRunner, tmp_path: Path):
    """The line counts the inventory's firewalls: none at all, and one without policies hit like the rest."""
    _load(cli_runner, tmp_path, "addresses:\n  - {name: lan, values: [10.0.0.0/8]}\n")
    assert cli_runner.invoke(cli, ["classify"]).stderr == "0 of 0 firewalls from cache\n"

    _load(cli_runner, tmp_path, YAML + "  - {name: empty, addresses: []}\n")
    runs = [cli_runner.invoke(cli, ["classify", *extra]) for extra in ([], [], ["--no-cache"])]
    assert [r.stderr for r in runs] == [f"{n} of 2 firewalls from cache\n" for n in (0, 2, 0)]


def test_cache_clear(cli_runner: CliRunner, tmp_path: Path):
    """Clearing needs a yes; declining keeps the file, yes deletes every workspace."""
    path = _load(cli_runner, tmp_path)
    db = tmp_path / ".fireman" / "fireman.db"
    declined = cli_runner.invoke(cli, ["cache", "clear"], input="n\n")
    assert declined.exit_code != 0
    assert db.is_file()
    assert cli_runner.invoke(cli, ["cache", "clear", "--yes"]).exit_code == 0
    assert not db.exists()
    assert cli_runner.invoke(cli, ["load", str(path)]).exit_code == 0


def test_cache_clear_one_workspace(cli_runner: CliRunner, tmp_path: Path):
    """--name removes one workspace and keeps the others."""
    path = _load(cli_runner, tmp_path)
    assert cli_runner.invoke(cli, ["load", str(path), "--name", "x"]).exit_code == 0
    result = cli_runner.invoke(cli, ["cache", "clear", "--name", "x", "--yes"])
    assert result.output == "Workspace 'x' cleared.\n"
    assert cli_runner.invoke(cli, ["classify", "--name", "x"]).exit_code == 2
    assert cli_runner.invoke(cli, ["classify"]).exit_code == 0
    again = cli_runner.invoke(cli, ["cache", "clear", "--name", "x", "--yes"])
    assert again.exit_code == 2
    assert "Invalid value for '--name': no workspace 'x'" in again.output


def test_usage_json(cli_runner: CliRunner, tmp_path: Path):
    """Uses of a name are rendered as JSON."""
    _load(cli_runner, tmp_path)
    result = cli_runner.invoke(cli, ["usage", "lan", "--format", "json"])
    assert result.exit_code == 0
    found = json.loads(result.output)
    assert (found["scope"], found["name"], found["kind"]) == (None, "lan", "address")
    assert found["groups"] == []
    assert [(r["firewall"], r["name"], r["via"]) for r in found["rules"]] == [("edge", "narrow", None)]


def test_empty_firewall_is_loaded(cli_runner: CliRunner, tmp_path: Path):
    """A firewall with nothing in it still counts and can be looked at."""
    result = cli_runner.invoke(cli, ["load", str(_load(cli_runner, tmp_path, YAML + "  - name: empty\n"))])
    assert "2 firewalls" in result.output, result.output
    assert cli_runner.invoke(cli, ["usage", "lan", "--firewall", "empty"]).exit_code == 0


def test_usage_unknown(cli_runner: CliRunner, tmp_path: Path):
    """An unknown name or firewall is a usage error."""
    _load(cli_runner, tmp_path)
    assert cli_runner.invoke(cli, ["usage", "nope", "--firewall", "edge"]).exit_code == 2
    assert cli_runner.invoke(cli, ["usage", "lan", "--firewall", "nope"]).exit_code == 2


PLACE_YAML = YAML.replace(
    "  - {name: lan, values: [10.0.0.0/8]}\n",
    "  - {name: lan, values: [10.0.0.0/8]}\nservices:\n  - {name: web, entries: [{protocol: 6, ports: [443, 443]}]}\n",
).replace("services: [any]}\n          - {order_id: 2", "services: [web]}\n          - {order_id: 2")
BASE = ["--firewall", "edge", "--policy", "inbound"]


def test_place_flags(cli_runner: CliRunner, tmp_path: Path):
    """Flags make one request, placed against the compiled policy; JSON parses back."""
    _load(cli_runner, tmp_path, PLACE_YAML)
    args = [
        "place",
        *BASE,
        "--action",
        "accept",
        "--src",
        "lan",
        "--dst",
        "any",
        "--service",
        "web",
        "--format",
        "json",
    ]
    result = cli_runner.invoke(cli, args)
    assert result.exit_code == 0, result.output
    [entry] = json.loads(result.stdout)
    assert entry["name"] is None
    assert entry["placement"]["action"] == "accept"
    assert entry["placement"]["granted"][0]["rule"] == {"order_id": 1, "name": "wide"}
    assert entry["placement"]["options"] == []


def test_place_raw_flags(cli_runner: CliRunner, tmp_path: Path):
    """Raw IPs and typed service flags make a request without any named objects."""
    _load(cli_runner, tmp_path, PLACE_YAML)
    args = ["place", *BASE, "--action", "accept", "--src", "10.1.0.0/16", "--dst", "192.168.0.1"]
    args += ["--tcp", "443", "--udp-range", "1000", "2000", "--icmp", "8", "--format", "json"]
    result = cli_runner.invoke(cli, args)
    assert result.exit_code == 0, result.output
    [entry] = json.loads(result.stdout)
    placement = entry["placement"]
    assert [d["rule"]["name"] for d in placement["granted"]] == ["wide"]  # the TCP 443 part, via `web`
    assert [d["rule"]["name"] for d in placement["missing"]] == ["narrow"]  # UDP and ICMP fall to the default action
    assert placement["options"]


def test_covered_typed_flags(cli_runner: CliRunner, tmp_path: Path):
    """--tcp matching an allowed rule is covered; another port is not."""
    _load(cli_runner, tmp_path, PLACE_YAML)
    args = ["covered", *BASE, "--action", "accept", "--src", "10.1.0.0/16", "--dst", "1.1.1.1", "--format", "json"]
    assert cli_runner.invoke(cli, [*args, "--tcp", "443"]).exit_code == 0
    assert cli_runner.invoke(cli, [*args, "--tcp", "80"]).exit_code == 1


SPORT_YAML = YAML.replace(
    "services: [any]}\n          - {order_id: 2",
    "services: [{protocol: 6, ports: [443, 443], source_ports: [1024, 65535]}]}\n          - {order_id: 2",
)


def test_covered_source_ports(cli_runner: CliRunner, tmp_path: Path):
    """Without --src-ports a request asks about every source port; with it, only about those."""
    _load(cli_runner, tmp_path, SPORT_YAML)
    args = ["covered", *BASE, "--action", "accept", "--src", "lan", "--dst", "any", "--format", "json"]
    unlimited = cli_runner.invoke(cli, [*args, "--tcp", "443"])
    assert unlimited.exit_code == 1, unlimited.output
    [entry] = json.loads(unlimited.stdout)
    assert entry["coverage"]["missing"][0]["traffic"][0]["services"] == ["tcp 443 sport 0-1023"]
    inside = cli_runner.invoke(cli, [*args, "--tcp", "443", "--src-ports", "1024", "65535"])
    assert inside.exit_code == 0, inside.output


def test_place_source_ports_apply_to_every_port_flag(cli_runner: CliRunner, tmp_path: Path):
    """--src-ports limits each TCP and UDP flag and leaves other services alone."""
    _load(cli_runner, tmp_path, SPORT_YAML)
    args = ["place", *BASE, "--action", "accept", "--src", "lan", "--dst", "any", "--format", "json"]
    args += ["--tcp", "80", "--udp-range", "53", "54", "--icmp", "8", "--src-ports", "5000", "5000"]
    result = cli_runner.invoke(cli, args)
    assert result.exit_code == 0, result.output
    [entry] = json.loads(result.stdout)
    services = [s for d in entry["placement"]["missing"] for row in d["traffic"] for s in row["services"]]
    assert services == ["icmp type 8", "tcp 80 sport 5000", "udp 53-54 sport 5000"]


@pytest.mark.parametrize(
    ("flags", "message"),
    [
        (["--service", "any", "--src-ports", "1", "2"], "--src-ports: needs --tcp, --udp, --tcp-range or --udp-range"),
        (["--icmp", "8", "--src-ports", "1", "2"], "--src-ports: needs --tcp, --udp, --tcp-range or --udp-range"),
        (["--tcp", "80", "--udp", "53", "--src-ports", "2", "1"], "--src-ports 2 1: "),
        (["--tcp", "80", "--src-ports", "1", "2", "--src-ports", "3", "4"], "--src-ports: give it once"),
    ],
)
def test_source_ports_flag_errors(cli_runner: CliRunner, tmp_path: Path, flags: list[str], message: str):
    """A misused or bad --src-ports exits 2 with one line naming it."""
    _load(cli_runner, tmp_path, SPORT_YAML)
    result = cli_runner.invoke(cli, ["covered", *BASE, "--action", "accept", "--src", "lan", "--dst", "any", *flags])
    assert result.exit_code == 2, result.output
    assert result.output.count("--src-ports") == 1
    assert message in result.output


def test_source_ports_not_with_requests(cli_runner: CliRunner, tmp_path: Path):
    """--src-ports cannot be combined with --requests, which carries its own source ports."""
    _load(cli_runner, tmp_path, SPORT_YAML)
    file = tmp_path / "r.yaml"
    file.write_text("- {sources: [lan], destinations: [any], services: [any]}\n", encoding="utf-8")
    args = ["covered", *BASE, "--action", "accept", "--requests", str(file), "--src-ports", "1", "2"]
    result = cli_runner.invoke(cli, args)
    assert result.exit_code == 2
    assert "cannot be combined" in result.output


def test_typed_flag_errors(cli_runner: CliRunner, tmp_path: Path):
    """Bad entries, mixing with --requests and a missing service all exit 2."""
    _load(cli_runner, tmp_path, PLACE_YAML)
    base = ["place", *BASE, "--action", "accept", "--src", "lan", "--dst", "any"]
    result = cli_runner.invoke(cli, [*base, "--protocol", "6"])
    assert result.exit_code == 2
    assert "--protocol 6" in result.output
    result = cli_runner.invoke(cli, [*base, "--tcp-range", "443", "80"])
    assert result.exit_code == 2
    assert "--tcp-range 443 80" in result.output
    file = tmp_path / "r.yaml"
    file.write_text("- {sources: [lan], destinations: [any], services: [any]}\n", encoding="utf-8")
    both = cli_runner.invoke(cli, ["place", *BASE, "--action", "accept", "--tcp", "443", "--requests", str(file)])
    assert both.exit_code == 2
    assert "cannot be combined" in both.output
    assert cli_runner.invoke(cli, base).exit_code == 2


def test_requests_file_nested_too_deeply(cli_runner: CliRunner, tmp_path: Path):
    """A hopelessly nested requests file is a usage error, not a traceback."""
    _load(cli_runner, tmp_path, PLACE_YAML)
    file = tmp_path / "deep.yaml"
    file.write_text("- sources: " + "[" * 5000 + "]" * 5000, encoding="utf-8")
    result = cli_runner.invoke(cli, ["place", *BASE, "--action", "accept", "--requests", str(file)])
    assert result.exit_code == 2
    assert "nested too deeply" in result.output


def test_requests_file_with_an_impossible_date(cli_runner: CliRunner, tmp_path: Path):
    """A value YAML cannot build is a usage error with its line, not a traceback."""
    _load(cli_runner, tmp_path, PLACE_YAML)
    file = tmp_path / "date.yaml"
    file.write_text("- name: 2024-02-30\n", encoding="utf-8")
    result = cli_runner.invoke(cli, ["place", *BASE, "--action", "accept", "--requests", str(file)])
    assert result.exit_code == 2
    assert "not a valid timestamp" in result.output
    assert "line 1, column 9" in result.output


def test_flag_problems_come_out_together(cli_runner: CliRunner, tmp_path: Path):
    """A bad typed flag does not hide the other problems, and each names its flag."""
    _load(cli_runner, tmp_path, PLACE_YAML)
    args = ["place", *BASE, "--src", "nope", "--dst", "any", "--service", "lan", "--tcp", "70000"]
    result = cli_runner.invoke(cli, args)
    assert result.exit_code == 2
    assert result.output.splitlines()[-4:] == [
        "Error: --tcp 70000: port 70000 is outside 0-65535",
        "--action: missing; give accept or deny",
        "--src: unknown address name or invalid address 'nope'",
        "--service: 'lan' is address, expected service",
    ]


def test_place_requests_file(cli_runner: CliRunner, tmp_path: Path):
    """A request's own action wins over --action, and services may be entry mappings."""
    _load(cli_runner, tmp_path, PLACE_YAML)
    file = tmp_path / "r.yaml"
    file.write_text(
        "- {name: a, sources: [lan], destinations: [any], services: [web]}\n"
        "- {name: b, action: deny, sources: [11.0.0.0/8], destinations: [any],"
        " services: [{protocol: 17, ports: [53, 53]}]}\n",
        encoding="utf-8",
    )
    result = cli_runner.invoke(cli, ["place", *BASE, "--action", "accept", "--requests", str(file), "--format", "json"])
    assert result.exit_code == 0, result.output
    first, second = json.loads(result.output)
    assert (first["name"], first["placement"]["action"]) == ("a", "accept")
    assert (second["name"], second["placement"]["action"]) == ("b", "deny")
    assert second["placement"]["granted"][0]["rule"] == {"order_id": None, "name": None}  # the default action


def test_covered_exit_codes(cli_runner: CliRunner, tmp_path: Path):
    """Exit 0 when every request is covered, 1 when any is not."""
    _load(cli_runner, tmp_path, PLACE_YAML)
    args = ["covered", *BASE, "--src", "lan", "--dst", "any", "--service", "web", "--format", "json"]
    ok = cli_runner.invoke(cli, [*args, "--action", "accept"])
    assert ok.exit_code == 0
    assert json.loads(ok.output)[0]["coverage"]["covered"] is True
    bad = cli_runner.invoke(cli, [*args, "--action", "deny"])
    assert bad.exit_code == 1
    assert json.loads(bad.output)[0]["coverage"]["covered"] is False


def test_empty_request_is_input_error(cli_runner: CliRunner, tmp_path: Path):
    """A request that matches no traffic is never vacuously covered."""
    text = YAML.replace(
        "firewalls:",
        "  - {name: big, values: [10.0.0.0/7]}\n"
        "groups:\n"
        "  - {name: none, kind: address, include: [lan], exclude: [big]}\n"
        "firewalls:",
    )
    _load(cli_runner, tmp_path, text)
    flags = ["--src", "none", "--dst", "any", "--service", "any", "--action", "accept"]
    for command in ("covered", "place"):
        result = cli_runner.invoke(cli, [command, *BASE, *flags])
        assert result.exit_code == 2
        assert "request: matches no traffic" in result.output
    file = tmp_path / "r.yaml"
    file.write_text(
        "- {sources: [lan], destinations: [any], services: [any]}\n"
        "- {sources: [none], destinations: [any], services: [any]}\n"
    )
    result = cli_runner.invoke(cli, ["covered", *BASE, "--action", "accept", "--requests", str(file)])
    assert result.exit_code == 2
    assert "requests[1]: matches no traffic" in result.output


def test_request_input_errors(cli_runner: CliRunner, tmp_path: Path):
    """Every bad input exits 2 and lists all of its problems."""
    _load(cli_runner, tmp_path, PLACE_YAML)
    flags = ["--src", "lan", "--dst", "any", "--service", "web", "--action", "accept"]
    file = tmp_path / "r.yaml"

    file.write_text("- [broken\n", encoding="utf-8")
    result = cli_runner.invoke(cli, ["place", *BASE, "--action", "accept", "--requests", str(file)])
    assert result.exit_code == 2
    assert "r.yaml" in result.output

    file.write_text("- {sources: [lan], sources: [any], destinations: [any], services: [any]}\n", encoding="utf-8")
    result = cli_runner.invoke(cli, ["place", *BASE, "--action", "accept", "--requests", str(file)])
    assert result.exit_code == 2
    assert f"{file}: line 1: duplicate key 'sources'" in result.output

    file.write_text(
        "- {sources: [lan], destinations: [any], services: [{protocol: 6, ports: [1, 99999]}]}\n"
        "- {sources: [lan], destinations: [any]}\n",
        encoding="utf-8",
    )
    result = cli_runner.invoke(cli, ["covered", *BASE, "--action", "accept", "--requests", str(file)])
    assert result.exit_code == 2
    assert "requests[0].services.0" in result.output
    assert "requests[1].services" in result.output

    file.write_text(
        "- {name: x, sources: [nope], destinations: [web], services: [any]}\n"
        "- {sources: [lan], destinations: [any], services: [any]}\n",
        encoding="utf-8",
    )
    result = cli_runner.invoke(cli, ["place", *BASE, "--requests", str(file)])
    assert result.exit_code == 2
    assert "requests[0].sources: unknown address name or invalid address 'nope'" in result.output
    assert "requests[0].destinations: 'web' is service, expected address" in result.output
    assert "requests[1].action: missing; set it in the request or pass --action" in result.output

    both = cli_runner.invoke(cli, ["place", *BASE, *flags, "--requests", str(file)])
    assert both.exit_code == 2
    assert "cannot be combined" in both.output
    assert cli_runner.invoke(cli, ["place", *BASE, "--src", "lan"]).exit_code == 2
    for firewall, policy in (("nope", "inbound"), ("edge", "nope")):
        result = cli_runner.invoke(cli, ["covered", "--firewall", firewall, "--policy", policy, *flags])
        assert result.exit_code == 2
        assert "nope" in result.output


def test_requests_file_unreadable_or_empty(cli_runner: CliRunner, tmp_path: Path):
    """A non-UTF-8 file names the file; an empty file or [] is no requests, never a pass. Both exit 2."""
    _load(cli_runner, tmp_path, PLACE_YAML)
    file = tmp_path / "r.yaml"
    file.write_bytes(b"\xff\xfe- bad")
    result = cli_runner.invoke(cli, ["covered", *BASE, "--action", "accept", "--requests", str(file)])
    assert result.exit_code == 2
    assert f"{file}: 'utf-8' codec can't decode" in result.output

    for text in ("[]\n", ""):
        file.write_text(text, encoding="utf-8")
        for command in ("place", "covered"):
            result = cli_runner.invoke(cli, [command, *BASE, "--action", "accept", "--requests", str(file)])
            assert result.exit_code == 2
            assert "requests: no requests" in result.output


UNNAMED_YAML = """\
addresses:
  - {name: lan, values: [10.0.0.0/8]}
firewalls:
  - name: edge
    policies:
      - name: inbound
        rules:
          - {order_id: 10, action: accept, sources: [lan], destinations: [any], services: [any]}
          - {order_id: 20, action: deny, sources: [lan], destinations: [any], services: [any]}
          - {order_id: 30, name: web-in, action: accept, sources: [lan], destinations: [any], services: [any]}
"""


def test_unnamed_rules_are_labelled_by_order_id(cli_runner: CliRunner, tmp_path: Path):
    """Rules without a name show their order_id, a named one its name, and the default action is spelled out."""
    _load(cli_runner, tmp_path, UNNAMED_YAML)
    result = cli_runner.invoke(cli, ["classify", "--format", "json"])
    assert result.exit_code == 0, result.output
    [entry] = json.loads(result.stdout)
    assert {(f["rule"]["order_id"], f["rule"]["name"]) for f in entry["findings"]} == {(20, None), (30, "web-in")}
    table = cli_runner.invoke(cli, ["classify"])
    assert "web-in" in table.output
    assert "20" in table.output

    args = ["place", *BASE, "--action", "accept", "--src", "192.168.0.0/16", "--dst", "any", "--service", "any"]
    placed = cli_runner.invoke(cli, args)
    assert placed.exit_code == 0, placed.output
    assert "default" in placed.output  # the table wraps "default action" at this width
    assert "insert" in placed.output
    assert "top" in placed.output
    assert cli_runner.invoke(cli, ["usage", "lan"]).exit_code == 0


def test_duplicate_service_flags(cli_runner: CliRunner, tmp_path: Path):
    """A repeated service is named by the flags as typed, not as a model repr."""
    _load(cli_runner, tmp_path, PLACE_YAML)
    base = ["place", *BASE, "--action", "accept", "--src", "lan", "--dst", "any"]
    result = cli_runner.invoke(cli, [*base, "--tcp", "80", "--tcp", "80"])
    assert result.exit_code == 2
    assert "--tcp 80: duplicate value" in result.output
    assert "PortEntry" not in result.output
    result = cli_runner.invoke(
        cli, [*base, "--tcp", "80", "--tcp-range", "80", "80", "--service", "web", "--service", "web"]
    )
    assert result.exit_code == 2
    assert "--tcp-range 80 80: same as --tcp 80" in result.output
    assert "--service web: duplicate value" in result.output


def test_bad_typed_flags_still_check_addresses(cli_runner: CliRunner, tmp_path: Path):
    """With every service flag bad, --src and --dst problems still show."""
    _load(cli_runner, tmp_path, PLACE_YAML)
    args = ["place", *BASE, "--action", "accept", "--src", "nope", "--dst", "gone", "--tcp", "70000"]
    result = cli_runner.invoke(cli, args)
    assert result.exit_code == 2
    assert result.output.splitlines()[-3:] == [
        "Error: --tcp 70000: port 70000 is outside 0-65535",
        "--src: unknown address name or invalid address 'nope'",
        "--dst: unknown address name or invalid address 'gone'",
    ]


def test_flag_request_that_fails_validation_skips_compile(
    cli_runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """With no request left to check, the policy is never compiled."""
    _load(cli_runner, tmp_path, PLACE_YAML)

    def no_compile(*args: object, **kwargs: object) -> None:
        raise AssertionError("compiled")

    monkeypatch.setattr("fireman.command.request.compile_inventory", no_compile)
    args = ["place", *BASE, "--action", "accept", "--src", "any", "--src", "any", "--dst", "any", "--tcp", "80"]
    result = cli_runner.invoke(cli, args)
    assert result.exit_code == 2
    assert "--src: " in result.output


BRACKET_YAML = """\
addresses:
  - {name: "web[prod]", values: [10.0.0.0/8]}
firewalls:
  - name: "edge[1]"
    policies:
      - name: "in[red]"
        rules:
          - {order_id: 10, name: "allow[web]", action: accept, sources: ["web[prod]"], destinations: [any],
             services: [any]}
          - {order_id: 20, name: "[/]x", action: deny, sources: ["web[prod]"], destinations: [any], services: [any]}
"""


def test_tables_print_names_verbatim(cli_runner: CliRunner, tmp_path: Path):
    """Brackets and emoji codes in names are printed as written, never read as rich markup."""
    _load(cli_runner, tmp_path, BRACKET_YAML)
    wide = {"COLUMNS": "200"}
    usage = cli_runner.invoke(cli, ["usage", "web[prod]"], env=wide)
    assert usage.exit_code == 0, usage.output
    assert "Uses of web[prod] (address, global)" in usage.output
    assert "edge[1]/in[red]" in usage.output
    assert "allow[web] (order_id 10)" in usage.output

    classify = cli_runner.invoke(cli, ["classify"], env=wide)
    assert classify.exit_code == 0, classify.output
    assert "[/]x (order_id 20)" in classify.output
    assert "edge[1]" in classify.output

    file = tmp_path / "requests.yaml"
    file.write_text(
        '- {name: "req[b]:smile:", sources: ["web[prod]"], destinations: [any], services: [any]}\n', encoding="utf-8"
    )
    base = ["--firewall", "edge[1]", "--policy", "in[red]", "--action", "accept", "--requests", str(file)]
    for command in ("place", "covered"):
        result = cli_runner.invoke(cli, [command, *base], env=wide)
        assert result.exit_code == 0, result.output
        assert "req[b]:smile:" in result.output
        assert "allow[web] (order_id 10)" in result.output


def test_log_level_info_writes_json_to_stderr(cli_runner: CliRunner):
    """`--log-level info` logs to stderr only; stdout stays the command's own output."""
    result = cli_runner.invoke(cli, ["--log-level", "INFO", "cache", "clear"], input="y\n")
    assert result.exit_code == 0
    events = [json.loads(line)["event"] for line in result.stderr.splitlines()]
    assert "clearing cache" in events
    assert "clearing cache" not in result.stdout


def test_log_level_default_is_quiet(cli_runner: CliRunner):
    """Info and debug records stay hidden unless asked for."""
    result = cli_runner.invoke(cli, ["cache", "clear"], input="y\n")
    assert result.exit_code == 0
    assert result.stderr == ""


def test_log_level_bad_value(cli_runner: CliRunner):
    """An unknown level is a usage error."""
    result = cli_runner.invoke(cli, ["--log-level", "loud", "cache", "clear"])
    assert result.exit_code == 2
    assert "--log-level" in result.stderr


def test_no_implicit_deny_flag_is_gone(cli_runner: CliRunner, tmp_path: Path):
    """The old flag is a usage error; the default action lives in the policy."""
    _load(cli_runner, tmp_path)
    result = cli_runner.invoke(cli, ["classify", "--no-implicit-deny"])
    assert result.exit_code == 2
    assert "--no-implicit-deny" in result.output


def test_covered_with_an_accepting_policy(cli_runner: CliRunner, tmp_path: Path):
    """With ``default_action: accept``, traffic no rule matches is covered for accept, not for deny."""
    rule = "{order_id: 1, name: block, action: deny, sources: [lan], destinations: [any], services: [any]}"
    text = YAML.split("firewalls:")[0] + (
        f"firewalls:\n  - name: edge\n    policies:\n      - name: inbound\n        default_action: accept\n"
        f"        rules:\n          - {rule}\n"
    )
    _load(cli_runner, tmp_path, text)
    args = ["covered", *BASE, "--src", "192.168.0.0/16", "--dst", "any", "--service", "any", "--format", "json"]
    ok = cli_runner.invoke(cli, [*args, "--action", "accept"])
    assert ok.exit_code == 0, ok.output
    assert json.loads(ok.output)[0]["coverage"]["covered"] is True
    bad = cli_runner.invoke(cli, [*args, "--action", "deny"])
    assert bad.exit_code == 1
    [missing] = json.loads(bad.output)[0]["coverage"]["missing"]
    assert missing["rule"] == {"order_id": None, "name": None}  # the default action decides


PATH_YAML = """\
addresses:
  - {name: lan, values: [10.0.0.0/8]}
  - {name: web, values: [192.168.0.1]}
firewalls:
  - name: edge
    policies:
      - name: inbound
        default_action: accept
        rules:
          - {order_id: 1, name: no-ssh, action: deny, sources: [lan], destinations: [any], services: [ssh]}
      - {name: unused}
  - name: core
    addresses:
      - {name: web, values: [192.168.0.2]}
    policies:
      - name: transit
        default_action: accept
        rules:
          - {order_id: 1, name: no-http, action: deny, sources: [any], destinations: [any], services: [http]}
services:
  - {name: ssh, entries: [{protocol: 6, ports: [22, 22]}]}
  - {name: http, entries: [{protocol: 6, ports: [80, 80]}]}
"""
PATH = ["covered", "--path", "edge::inbound", "--path", "core::transit"]


def test_covered_path(cli_runner: CliRunner, tmp_path: Path):
    """The exit code and the last row answer for the whole path, and each hop keeps its own row."""
    _load(cli_runner, tmp_path, PATH_YAML)
    flow = ["--src", "lan", "--dst", "any"]
    ok = cli_runner.invoke(cli, [*PATH, *flow, "--action", "accept", "--tcp", "443"])
    assert ok.exit_code == 0, ok.output

    half = [*PATH, *flow, "--tcp", "22", "--tcp", "80", "--format", "json"]
    denied = cli_runner.invoke(cli, [*half, "--action", "deny"])
    assert denied.exit_code == 0, denied.output
    [entry] = json.loads(denied.output)
    assert entry["coverage"]["covered"] is True
    assert entry["coverage"]["left"] == []
    assert [(h["firewall"], h["policy"], h["coverage"]["covered"]) for h in entry["coverage"]["hops"]] == [
        ("edge", "inbound", False),
        ("core", "transit", False),
    ]

    accepted = cli_runner.invoke(cli, [*half, "--action", "accept"])
    assert accepted.exit_code == 1
    [entry] = json.loads(accepted.output)
    assert entry["coverage"]["left"][0]["services"] == ["tcp 22", "tcp 80"]
    blockers = [h["coverage"]["missing"][0]["rule"]["name"] for h in entry["coverage"]["hops"]]
    assert blockers == ["no-ssh", "no-http"]


def test_covered_path_table(cli_runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Each hop shows its own answer and rules; the last row shows the path's answer and what is left."""
    monkeypatch.setenv("COLUMNS", "160")
    _load(cli_runner, tmp_path, PATH_YAML)

    def rows(action: str) -> list[list[str]]:
        flow = ["--src", "lan", "--dst", "192.168.0.1", "--tcp", "22", "--tcp", "443", "--action", action]
        lines = cli_runner.invoke(cli, [*PATH, *flow]).output.splitlines()
        return [[cell.strip() for cell in line.split("│")[1:-1]] for line in lines if line.startswith("│")]

    def traffic(*ports: int) -> str:
        return f"10.0.0.0/8 > 192.168.0.1/32 : {', '.join(f'tcp {port}' for port in ports)}"

    assert rows("accept") == [
        ["#1", "accept", "edge::inbound", "no", "default action", "no-ssh (order_id 1)"],
        ["", "", "", "", traffic(443), traffic(22)],
        ["", "", "core::transit", "yes", "default action", ""],
        ["", "", "", "", traffic(22, 443), ""],
        ["", "", "end to end", "no", "", traffic(22)],
    ]
    assert rows("deny")[-1] == ["", "", "end to end", "no", "", traffic(443)]


def test_covered_path_with_requests_file(cli_runner: CliRunner, tmp_path: Path):
    """Each request gets its own answer, and a name that differs between hops is blamed on its request."""
    _load(cli_runner, tmp_path, PATH_YAML)
    f = tmp_path / "r.yaml"
    f.write_text(
        "- {name: ok, sources: [lan], destinations: [192.168.0.1], services: [{protocol: 6, ports: [443, 443]}]}\n"
        "- {name: ssh, sources: [lan], destinations: [192.168.0.1], services: [ssh]}\n",
        encoding="utf-8",
    )
    args = [*PATH, "--requests", str(f), "--action", "accept", "--format", "json"]
    result = cli_runner.invoke(cli, args)
    assert result.exit_code == 1
    assert [(e["name"], e["coverage"]["covered"]) for e in json.loads(result.output)] == [("ok", True), ("ssh", False)]

    f.write_text("- {sources: [lan], destinations: [web], services: [ssh]}\n", encoding="utf-8")
    result = cli_runner.invoke(cli, args)
    assert result.exit_code == 2
    assert "requests[0].destinations: 'web' on 'edge' is not the same as on 'core'" in result.output


@pytest.mark.parametrize(
    ("scope", "message"),
    [
        (
            ["--path", "edge:inbound", "--path", "core::transit", "--path", "core::transit", "--path", ""],
            "Error: --path 'edge:inbound': no such policy; write FIREWALL::POLICY, see `fireman list policies`\n"
            "--path 'core::transit': duplicate value\n"
            "--path '': no such policy; write FIREWALL::POLICY, see `fireman list policies`\n",
        ),
        (["--path", "edge::inbound", "--policy", "inbound"], "--path cannot be combined"),
        (["--path", "edge::inbound", "--firewall", ""], "--path cannot be combined"),
        (["--policy", "inbound"], "give --firewall and --policy, or --path"),
        ([], "give --firewall and --policy, or --path"),
    ],
)
def test_covered_path_input_errors(cli_runner: CliRunner, tmp_path: Path, scope: list[str], message: str):
    _load(cli_runner, tmp_path, PATH_YAML)
    result = cli_runner.invoke(
        cli, ["covered", *scope, "--src", "any", "--dst", "any", "--tcp", "22", "--action", "accept"]
    )
    assert result.exit_code == 2
    assert message in result.output


def test_path_label_that_fits_two_policies(cli_runner: CliRunner, tmp_path: Path):
    """Names may hold ``::``; a label two policies share is refused, one that only looks odd is fine."""
    text = (
        "firewalls:\n"
        "  - {name: a, policies: [{name: 'b::c'}, {name: 'x::y'}]}\n"
        "  - {name: 'a::b', policies: [{name: c}]}\n"
    )
    _load(cli_runner, tmp_path, text)
    flow = ["--src", "any", "--dst", "any", "--service", "any", "--action", "deny"]
    both = cli_runner.invoke(cli, ["covered", "--path", "a::b::c", *flow])
    assert both.exit_code == 2
    assert "could be policy 'b::c' of firewall 'a', policy 'c' of firewall 'a::b'" in both.output
    assert cli_runner.invoke(cli, ["covered", "--path", "a::x::y", *flow]).exit_code == 0


def test_path_through_two_policies_of_one_firewall(cli_runner: CliRunner, tmp_path: Path):
    """Both policies of the firewall are compiled, and an empty one denies by default."""
    _load(cli_runner, tmp_path, PATH_YAML)
    args = ["covered", "--path", "edge::unused", "--path", "edge::inbound", "--src", "any", "--dst", "any"]
    result = cli_runner.invoke(cli, [*args, "--tcp", "443", "--action", "accept", "--format", "json"])
    assert result.exit_code == 1
    [entry] = json.loads(result.output)
    assert [h["coverage"]["covered"] for h in entry["coverage"]["hops"]] == [False, True]


def test_place_still_needs_one_policy(cli_runner: CliRunner, tmp_path: Path):
    """``place`` has no ``--path``, so it keeps both options required."""
    _load(cli_runner, tmp_path, PATH_YAML)
    flow = ["--src", "any", "--dst", "any", "--tcp", "22", "--action", "accept"]
    missing = cli_runner.invoke(cli, ["place", "--firewall", "edge", *flow])
    assert missing.exit_code == 2
    assert "Missing option '--policy'" in missing.output
    assert cli_runner.invoke(cli, ["place", "--path", "edge::inbound", *flow]).exit_code == 2
