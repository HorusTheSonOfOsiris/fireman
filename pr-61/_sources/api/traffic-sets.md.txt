---
description: >-
  Build and combine exact sets of packets as BDD-backed TrafficSet objects in Python, and walk a firewall policy that has no inventory.
---

# Traffic sets by hand

Under every rule, request and object is a `TrafficSet`: an exact set of
packets, stored as one BDD over five axes (source and destination address,
source and destination port, protocol). You can build and combine sets yourself, and even walk a
policy that never came from an inventory. That is handy for tests, for
rules from a source Fireman can't read, and for questions the CLI doesn't ask.

The full script is below; it reads no files.

:::{dropdown} `traffic_sets.py`

```{literalinclude} ../../examples/api/traffic_sets.py
:language: python
```

:::

## Building sets

```{literalinclude} ../../examples/api/traffic_sets.py
:language: python
:start-at: "from functools"
:end-before: "# A small manager"
```

```{literalinclude} ../../examples/api/traffic_sets.py
:language: python
:start-at: "# A small manager"
:end-before: "# traffic() parses"
```

Every set is built in a `BDDManager` (see {doc}`compiling` for sizing) and
keeps a reference to it. There are three constructors:

**`TrafficSet.everything(bdd)`**
: All traffic.

**`TrafficSet.nothing(bdd)`**
: The empty set.

**`TrafficSet.from_blocks(bdd, sources, destinations, services)`**
: Each argument is a sequence, and the set is the union within each axis,
intersected across axes. Sources and destinations are `IPv4Address` or
`IPv4Network` values, services are entries (`PortEntry`, `IcmpEntry`,
`ProtocolEntry`). `ANY` in a sequence leaves that axis free. An empty
sequence is an empty union, so the result is empty.

`from_blocks` takes values that are already validated. To write sets from
strings, use the `traffic(bdd, sources, destinations, *services)` builder:
addresses are CIDR strings parsed strictly as networks (a bare address is a
`/32`, host bits set raise `ValueError`), and services follow as arguments.
Bind the manager once with `functools.partial`, as the script does with
`flow = partial(traffic, bdd)`, and every later call reads like
`flow(["10.1.0.0/16"], ["192.168.10.0/24"], tcp(22))`.

The service builders return entries:

**`tcp(lo, hi=None, source_ports=None)`, `udp(...)`**
: One destination port, or the range `lo` to `hi`. `source_ports=(1024, 65535)`
limits the source port; left out, any matches.

**`icmp(icmp_type=None, icmp_code=None)`**
: One ICMP type, optionally one code; no arguments is all of ICMP.

**`TCP_ANY`, `UDP_ANY`, `ICMP_ANY`**
: Every TCP port, every UDP port, all of ICMP.

**`ProtocolEntry(protocol=N)`**
: A protocol without ports, such as GRE (47) or ESP (50).

**`ANY`**
: The string `"any"`: every address, or every service.

Fireman is IPv4 only, so IPv6 addresses and IPv6-only protocols are rejected.

## Combining and inspecting

```{literalinclude} ../../examples/api/traffic_sets.py
:language: python
:start-at: "# traffic() parses"
:end-before: "# A policy with no inventory"
```

**`a | b`, `a & b`, `a - b`**
: Union, intersection and difference, also as `union`, `intersection` and
`difference`. Both sets must come from the same manager, or `ValueError`.

**`is_empty`**
: Whether the set holds no traffic. Test this, not `== nothing`. Subset tests
are differences: `(a - b).is_empty` means `a` is inside `b`.

**`project(axis)`**
: Keep one axis (`"src"`, `"dst"` or `"service"`, which is both ports and
protocol together) and free the others. Exact for a set that is a product of axes,
as every `from_blocks` set and every single rule is; not for a union of
several rules.

**`widen(other)`**
: Add `other`'s values to each axis, as if you added them to a rule's fields.
The result can be larger than `self | other`, as the output shows: the new
source also gets the old services.

**`rows`**
: The set formatted as rows with `sources`, `destinations` and `services`
lists, merged so there are few of them. Computed once per set. `repr(set)`
shows the same.

Sets compare and hash by their BDD node, so two sets with the same traffic are
equal however they were built.

## A policy with no inventory

`CompiledPolicy(bdd, rules, universe=None, default_action="deny")` takes
`TrafficRule(action, traffic, id=None, negated=False)` tuples in policy order
and walks them at once. `id` is the `RuleId` model that findings and placements
use; `negated` marks a rule with a negated list, which is never widened.

:::{note}
A rule without an `id` is named by its 1-based position in `rules`: the third
rule becomes `RuleId(order_id=3)`, shown as `order_id 3`. Findings,
placements and its state's `id` all use that, so `report.label(state.id)`
reads like a report. Give rules an `id` when their position isn't their
`order_id`, or the names won't match your firewall.
:::

```{literalinclude} ../../examples/api/traffic_sets.py
:language: python
:start-at: "# A policy with no inventory"
```

`universe` limits the traffic the walk starts with, so the first residual is
the universe instead of all traffic, and `place`, `coverage` and `is_covered` only look at
the part of a request inside it. With `default_action="unknown"`, what no rule
matches stays undecided: it
is left in the last state's `residual` and shows up in `missing` with
`rule=None`.

`report.label` turns a `RuleId` into the name the tables use, `default action` and
`undecided (default action unknown)` included:

```{literalinclude} ../../examples/api/traffic_sets.py
:language: python
:start-at: "def show"
:end-before: "# A small manager"
```

## Output

```text
everything:
  0.0.0.0/0 > 0.0.0.0/0 : any
nothing:
  (empty)
from_blocks:
  10.1.0.0/16 > 192.168.10.53/32 : tcp 53, udp 53
web | ssh:
  10.1.0.0/16 > 192.168.10.0/24 : tcp 22, tcp 80, tcp 443
web & admin_net:
  10.1.5.0/24 > 192.168.10.0/24 : tcp 80, tcp 443
web - admin_net:
  10.1.0.0/22, 10.1.4.0/24, 10.1.6.0/23, 10.1.8.0/21, 10.1.16.0/20, 10.1.32.0/19, 10.1.64.0/18, 10.1.128.0/17 > 192.168.10.0/24 : tcp 80, tcp 443
(web & ssh).is_empty: True
web is inside web | ssh: True
(web - admin_net).project('src'):
  10.1.0.0/22, 10.1.4.0/24, 10.1.6.0/23, 10.1.8.0/21, 10.1.16.0/20, 10.1.32.0/19, 10.1.64.0/18, 10.1.128.0/17 > 0.0.0.0/0 : any
web.project('service'):
  0.0.0.0/0 > 0.0.0.0/0 : tcp 80, tcp 443
web.widen(ping):
  10.1.0.0/16, 10.2.0.0/16 > 192.168.10.0/24 : icmp type 8, tcp 80, tcp 443
web | ping (for comparison):
  10.1.0.0/16 > 192.168.10.0/24 : tcp 80, tcp 443
  10.2.0.0/16 > 192.168.10.0/24 : icmp type 8
whole protocols to one host:
  0.0.0.0/0 > 192.168.10.5/32 : icmp, tcp, udp, gre
a port range and one ICMP code:
  10.1.0.0/16 > 192.168.10.5/32 : icmp type 3 code 4, tcp 8000-8080
== states
  no-ssh (order_id 10): deny, fires: True
  ssh (order_id 20): accept, fires: True
  order_id 30: accept, fires: False
  order_id 4: accept, fires: True
  default action: deny, fires: True
== classify
  ssh (order_id 20) generalization, related ['no-ssh (order_id 10)']
  ssh (order_id 20) correlated, related ['no-ssh (order_id 10)']
  order_id 30 shadowed, related ['no-ssh (order_id 10)']
== place
  covered: False
  missing: ['no-ssh (order_id 10)']
  insert after top, before no-ssh (order_id 10), overrides ['no-ssh (order_id 10)']
undecided LAN to DMZ TCP:
  10.1.0.0/16 > 192.168.10.0/24 : tcp 0-21, tcp 23-79, tcp 81-442, tcp 444-65535
tcp 8080 covered: False, missing: ['undecided (default action unknown)']
```

Addresses are never shortened: `web - admin_net` is written as the eight
prefixes that make up `10.1.0.0/16` without `10.1.5.0/24`.
