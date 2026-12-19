---
description: >-
  Call place and covered from Python to check if traffic is already allowed or blocked by a firewall policy and where a new rule goes.
---

# Placing and checking requests

These are the calls behind `fireman place` and `fireman covered`: is some
traffic already allowed (or blocked), and if not, where does a rule go? A
request is checked against one compiled policy, or a path of them, as they
stand; nothing is changed.

The full script is below; it reads `estate.yaml`, `core.yaml` and
`requests.yaml` from the current directory.

:::{dropdown} `placement.py`

```{literalinclude} ../../examples/api/placement.py
:language: python
```

:::

:::{dropdown} `estate.yaml`

```{literalinclude} ../../examples/estate.yaml
:language: yaml
```

:::

:::{dropdown} `core.yaml`

```{literalinclude} ../../examples/core.yaml
:language: yaml
```

:::

:::{dropdown} `requests.yaml`

```{literalinclude} ../../examples/requests.yaml
:language: yaml
```

:::

## From values to a request

`CompiledInventory.request(firewall, sources, destinations, services)` turns
values into one `TrafficSet` in the inventory's own manager, so it can meet
the compiled rules:

**Sources and destinations**
: `ANY`, a name visible from `firewall` (its own objects first, then global
ones, as in its rules), or an address literal such as `"10.1.2.3"` or
`"10.1.0.0/16"`. A name wins over a literal that looks the same.

**Services**
: `ANY`, a visible service name, or a service entry: `tcp(443)`,
`tcp(443, source_ports=(1024, 65535))`, `udp(53)`, `tcp(8000, 8080)`, `icmp(8)`, `icmp(3, 4)`, or any
`PortEntry`, `IcmpEntry` or `ProtocolEntry` model.

Each list is a union, and the three are intersected, just like a rule. Wrap the
result in `TrafficRule(action, traffic)` to get a request the policy can
answer.

```{literalinclude} ../../examples/api/placement.py
:language: python
:start-at: "bdd = BDDManager"
:end-before: "click.echo(\"== accept ping"
```

`request` raises `KeyError` for an unknown firewall. Every bad value (an
unknown name, a name of the wrong kind, an invalid literal) is collected into
one `ValueError`, one `field: message` line per value:

```{literalinclude} ../../examples/api/placement.py
:language: python
:start-at: "click.echo(\"== bad requests\")"
:end-before: "click.echo(\"== requests.yaml"
```

## Placement

`CompiledPolicy.place(rule)` returns a `Placement` model:

**Granted**
: `Decision(rule, traffic)` entries for the parts of the request that
already get the action, one per deciding rule.

**Missing**
: The same for the parts that don't. `rule` is `RuleId()` for the default
action, and `None` for traffic no rule decides (only when the policy's
`default_action` is `unknown`).

**Options**
: Ways to grant the missing part, best first: whole request granted, then
fewest overrides, then widen before insert, then policy order. Empty when
nothing is missing.

Each option is an `Insert` or a `Widen` model, told apart by `kind` or with
`match`:

**`Insert(after, before)`**
: Add a new rule anywhere between rule `after` and rule `before`; every spot
in that band has the same effect. `after=None` is the top, `before=None` the
end.

**`Widen(rule)`**
: Add the request's sources, destinations and services to an existing rule
with the same action. Only offered when that adds no traffic beyond the
request, and never for an empty rule or one with a negated list.

Both carry `overrides`, the explicit rules that would lose traffic to the
change (check these: overriding a deny opens what someone closed), and `left`,
the part of the request still not granted afterwards. Traffic in decisions and
in `left` is already formatted as rows of sources, destinations and services.

```{literalinclude} ../../examples/api/placement.py
:language: python
:start-at: "def flows"
:end-before: "bdd = BDDManager"
```

```{literalinclude} ../../examples/api/placement.py
:language: python
:start-at: "click.echo(\"== accept ping"
:end-before: "click.echo(\"== coverage\")"
```

## Coverage

`coverage(rule)` is `place` without the options, so it is cheaper: a
`Coverage(action, covered, granted, missing)` model. `is_covered(rule)` is
just the yes or no. Both ignore traffic outside the policy's `universe`. Neither needs the request to be in the policy.

```{literalinclude} ../../examples/api/placement.py
:language: python
:start-at: "click.echo(\"== coverage\")"
:end-before: "click.echo(\"== along a path\")"
```

## Along a path

For traffic that crosses several firewalls, `CompiledInventory` has two more
calls:

**`path_request(firewalls, sources, destinations, services)`**
: Like `request`, but every value must mean the same traffic on each firewall.
A name that one of them overrides with something else is a `ValueError`.

**`path_coverage(hops, rule)`**
: Checks the request against each `(firewall, policy)` pair and returns a
`PathCoverage(action, covered, hops, left)` model. Accept is covered when every
hop accepts all of the request, deny when each part is denied by at least one
hop. `hops` has a `Hop(firewall, policy, coverage)` model per pair, checked
against the whole request, and `left` is the traffic that doesn't get the action.

```{literalinclude} ../../examples/api/placement.py
:language: python
:start-at: "click.echo(\"== along a path\")"
:end-before: "click.echo(\"== bad requests\")"
```

Both raise `KeyError` for an unknown firewall or policy. Addresses are taken to
stay the same along the path, so NAT is not followed.

## Many requests and a table

`PlaceRequest` is the model of one entry in a requests file. Validate a list
of them, resolve each, and wrap the answers in
`PlacedRequest(name, placement)` models for `report.to_place_table`, the table
`fireman place` prints. A request's `action` may be `None`, meaning "use the
default", so the script falls back to `accept`.

```{literalinclude} ../../examples/api/placement.py
:language: python
:start-at: "click.echo(\"== requests.yaml"
```

For `covered`, wrap `Coverage` results in `CoveredRequest(name, coverage)`
models and use `report.to_covered_table`. For a path, wrap `PathCoverage` results
in `CoveredPath(name, coverage)` models and use `report.to_path_table`.
`report.to_json` and `report.to_yaml` take any of these tuples too, with the traffic of every decision in
full.

## Output

```text
request: 198.51.100.0/24 > 192.168.10.10/31 : tcp 443
== accept HTTPS from a range block-abusers denies
  missing, decided by block-abusers (order_id 10): 198.51.100.0/24 > 192.168.10.10/31 : tcp 443
  option: insert after top, before block-abusers (order_id 10); overrides block-abusers (order_id 10); left nothing
== accept ping and SSH from the LAN to one DMZ host
  granted by allow-admin-ssh (order_id 60): 10.1.0.0/16 > 192.168.10.20/32 : tcp 22
  missing, decided by default action: 10.1.0.0/16 > 192.168.10.20/32 : icmp type 8
  option: insert after top, before allow-admin-ssh (order_id 60); overrides nothing; left nothing
  option: insert after allow-admin-ssh (order_id 60), before end; overrides nothing; left nothing
== deny web traffic from 192.0.2.0/24
  missing, decided by allow-web (order_id 20): 192.0.2.0/24 > 192.168.10.10/31 : tcp 80, tcp 443
  option: widen block-abusers (order_id 10); overrides allow-web (order_id 20); left nothing
  option: insert after top, before allow-web (order_id 20); overrides allow-web (order_id 20); left nothing
== coverage
web from anywhere covered: False (is_covered: False)
  granted by allow-web (order_id 20)
  missing, decided by block-abusers (order_id 10): 198.51.100.0/24 > 192.168.10.10/31 : tcp 80, tcp 443
ssh from lan to dmz-hosts covered: True
== along a path
  core::from-lan covered: False
  edge::outbound covered: True
  end to end covered: False, left 10.1.0.0/16 > 203.0.113.50/32 : tcp 80
== bad requests
KeyError: unknown firewall 'core'
ValueError, one line per bad value: 3 lines
== requests.yaml as a table
                                                       Placement
┏━━━━━━━━━━━━━━━━━┳━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━┳━━━━━━┓
┃ Request         ┃ Action ┃ Granted            ┃ Missing            ┃ Option              ┃ Overrides          ┃ Left ┃
┡━━━━━━━━━━━━━━━━━╇━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━╇━━━━━━┩
│ partner-https   │ accept │ allow-web          │                    │ none needed         │                    │      │
│                 │        │ (order_id 20)      │                    │                     │                    │      │
├─────────────────┼────────┼────────────────────┼────────────────────┼─────────────────────┼────────────────────┼──────┤
│ admin-ssh       │ accept │ allow-admin-ssh    │                    │ none needed         │                    │      │
│                 │        │ (order_id 60)      │                    │                     │                    │      │
├─────────────────┼────────┼────────────────────┼────────────────────┼─────────────────────┼────────────────────┼──────┤
│ monitoring-ping │ accept │                    │ default action     │ insert after top,   │                    │      │
│                 │        │                    │                    │ before end          │                    │      │
├─────────────────┼────────┼────────────────────┼────────────────────┼─────────────────────┼────────────────────┼──────┤
│ block-scanners  │ deny   │                    │ allow-web          │ widen block-abusers │ allow-web          │      │
│                 │        │                    │ (order_id 20)      │ (order_id 10)       │ (order_id 20)      │      │
├─────────────────┼────────┼────────────────────┼────────────────────┼─────────────────────┼────────────────────┼──────┤
│                 │        │                    │                    │ insert after top,   │ allow-web          │      │
│                 │        │                    │                    │ before allow-web    │ (order_id 20)      │      │
│                 │        │                    │                    │ (order_id 20)       │                    │      │
└─────────────────┴────────┴────────────────────┴────────────────────┴─────────────────────┴────────────────────┴──────┘
```

A few things to read off it:

- HTTPS from `198.51.100.0/24` can only be allowed by a new rule above
  `block-abusers`, which then loses that traffic.
- For ping and SSH to `192.168.10.20`, SSH is already granted by
  `allow-admin-ssh`. Widening that rule with ICMP is not offered, because the
  rule covers all of `dmz-hosts`, so it would also allow ping to every other
  host.
- Blocking `192.0.2.0/24` can widen `block-abusers` (adding the range to its
  sources adds nothing else), or insert a deny above `allow-web`. Both
  override `allow-web`; widening comes first since it adds no rule.
- Web traffic from anywhere is not covered: `block-abusers` denies part of it.

## The flow

```mermaid
sequenceDiagram
    participant You
    participant CI as CompiledInventory
    participant Policy as CompiledPolicy

    You->>CI: request(firewall, sources, destinations, services)
    alt unknown firewall
        CI-->>You: raise KeyError
    else bad values
        CI-->>You: raise ValueError (one line per value)
    else
        CI-->>You: TrafficSet (in CI.bdd)
    end
    You->>You: TrafficRule(action, traffic)
    You->>Policy: place(rule)
    Policy->>Policy: split the request by deciding state
    Policy->>Policy: one Insert per band, Widen per same-action rule
    Policy->>Policy: rank options
    Policy-->>You: Placement
    You->>Policy: coverage(rule) / is_covered(rule)
    Policy-->>You: Coverage / bool
```

The CLI compiles only the chosen policies for each run, one or a path of them,
from an inventory with the global objects and just the firewalls and policies it
needs. Do the same when your estate is large and you only need a few: build that
`Inventory` model and pass it to `compile_inventory`.
