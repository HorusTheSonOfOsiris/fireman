"""A tour of resources: decorators, scopes, schemas, converters and problems.

Each numbered part is shown on the Resources page with its output. Run it with
`python resources.py`; it reads the three CSV files next to it.
"""

import functools
from itertools import batched, groupby
from operator import itemgetter
from pathlib import Path
from typing import Any

import click
from pydantic import BaseModel

from fireman import MAX_MEMBERS, LoadError, Pipeline, Resource, Source, csv_file, csv_rows, resource

HERE = Path(__file__).parent

# 1. A resource from a generator


@resource("addresses")
def subnets(prefix: str, count: int):
    for i in range(count):
        yield {"name": f"{prefix}-{i}", "values": [f"10.{i}.0.0/16"]}


site = subnets("site", 2)  # nothing is read yet
click.echo(f"{site.name} {site.scope}")
for index, item in site.extract().items:
    click.echo(f"{index} {item}")

# 2. Scopes


@resource("services", firewall="edge")
def edge_services():
    yield {"name": "syslog", "entries": [{"protocol": 17, "ports": [514, 514]}]}


@resource("rules", firewall="edge", policy="inbound", default_action="unknown")
def edge_rules():
    yield {
        "order_id": 10,
        "action": "accept",
        "sources": ["any"],
        "destinations": ["10.0.0.5"],
        "services": ["syslog"],
    }


@resource("rules", firewall="edge")
def homeless_rules():
    yield from ()


click.echo(f"{edge_services().scope} {edge_rules().scope}")
click.echo(edge_rules().scoped(firewall="core", policy="outbound").scope)
click.echo(edge_rules().default_action)
try:
    Pipeline().load(Source((homeless_rules(),)))
except LoadError as exc:
    click.echo(exc.problems[0])

# 3. A schema and converters


class HostRow(BaseModel):
    host: str
    ip: str


def to_address(row: HostRow) -> dict[str, Any]:
    return {"name": row.host, "values": [row.ip]}


def tag(item: dict[str, Any]) -> dict[str, Any]:
    return {**item, "name": f"lab-{item['name']}"}


ROWS = [
    {"host": "nas", "ip": "10.0.0.5"},
    {"host": "printer"},
    {"host": "scanner", "ip": "10.0.0.7", "rack": "B2"},
]


@resource("addresses", schema=HostRow)
def hosts():
    yield from ROWS


base = hosts()
converted = base.add_map(to_address).add_map(tag)
click.echo(f"{len(base.maps)} {len(converted.maps)}")
out = converted.extract()
for index, item in out.items:
    click.echo(f"{index} {item}")
for problem in out.problems:
    click.echo(problem)

# 4. Which exceptions become problems


def no_home_networks(item: dict[str, Any]) -> dict[str, Any]:
    network = item["ip"] + "/32"  # KeyError if missing, TypeError if not a string
    if network.startswith("192.168."):
        raise ValueError(f"{item['host']} uses a home network address")
    return {"name": item["host"], "values": [network]}


@resource("addresses")
def raw_hosts():
    yield {"host": "nas", "ip": "10.0.0.5"}
    yield {"host": "printer"}
    yield {"host": "laptop", "ip": "192.168.1.20"}
    yield {"host": "phone", "ip": None}


for problem in raw_hosts().add_map(no_home_networks).extract().problems:
    click.echo(problem)


def strip_ip(item: dict[str, Any]) -> dict[str, Any]:
    return {"name": item["host"], "values": [item["ip"].strip()]}  # None has no strip()


try:
    raw_hosts().add_map(strip_ip).extract()
except AttributeError as exc:
    click.echo(f"propagated: {exc}")

# 5. csv_file

rows = csv_file(HERE / "hosts.csv", "addresses")
for index, row in rows.extract().items[:2]:
    click.echo(f"{index} {row}")

# 6. CSV options and missing files

# Excel writes a byte order mark and, in many locales, semicolons.
excel = csv_file(HERE / "excel-hosts.csv", "addresses", delimiter=";")


def from_excel(row: dict[str, str]) -> dict[str, Any]:
    return {"name": row["Name"], "values": [row["Address"]]}


for index, item in excel.add_map(from_excel).extract().items:
    click.echo(f"{index} {item}")

for problem in csv_file(Path("missing.csv"), "addresses").extract().problems:
    click.echo(problem)

# 7. A Resource built directly

RULES = [
    {"order_id": 10, "action": "deny", "sources": ["192.0.2.0/24"], "destinations": ["any"], "services": ["any"]},
]
direct = Resource("rules", functools.partial(iter, RULES), firewall="edge", policy="inbound")
click.echo(f"{direct.scope} {len(direct.extract().items)}")

# 8. Declaring the files a resource reads

click.echo([p.name for p in csv_file(HERE / "hosts.csv", "addresses").paths])
export = HERE / "excel-hosts.csv"  # a file your own generator reads
watched = direct.reads(export)
click.echo([p.name for p in watched.paths])

# 9. Several rows per item

by_name = itemgetter("Site")


@resource("addresses")
def networks(path: Path):
    for name, rows in groupby(sorted(csv_rows(path), key=by_name), key=by_name):
        for part, values in enumerate(batched((row["Network"] for row in rows), MAX_MEMBERS), 1):
            yield {"name": f"{name}-{part}", "values": values}


sites = networks(HERE / "networks.csv").reads(HERE / "networks.csv")
for index, item in sites.extract().items:
    click.echo(f"{index} {item}")
