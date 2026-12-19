---
description: >-
  Find everything that uses a firewall object name and render findings as a table, JSON or YAML from Python, as the CLI does.
---

# Usage and reports

Two things that need no BDD work of their own: finding everything that uses a
name, and rendering results the way the CLI does.

The full script is below; it reads `estate.yaml` from the current directory.

:::{dropdown} `usage_reports.py`

```{literalinclude} ../../examples/api/usage_reports.py
:language: python
```

:::

:::{dropdown} `estate.yaml`

```{literalinclude} ../../examples/estate.yaml
:language: yaml
```

:::

## Who uses a name

`Usage(inventory)` indexes a validated inventory once; nothing is compiled,
so it is quick on any estate. `usage.of(scope, name)` follows the name through
groups (includes and excludes, at any depth) to every rule that ends up using
it, and returns a `NameUsage` model:

**Scope**
: The scope that defines the name: the firewall if it has its own object of
  that name, else `None` for global. Lookup works as in rules (see
  {doc}`Concepts <../concepts>`): `of(None, name)` looks globally, `of("edge", name)`
  looks from `edge`.

**Kind**
: `address` or `service`. FQDNs and address groups are addresses.

**Groups**
: Each group using the name, as `GroupUse(scope, name, via)`.

**Rules**
: Each rule using the name, as `RuleUse(firewall, policy, order_id, name,
  via)`.

`via` is the nearest group the use goes through, or `None` for a direct use.
Literals and service entries in rules are not names, so they never show up.
An unknown firewall or name raises `KeyError`.

```{literalinclude} ../../examples/api/usage_reports.py
:language: python
:start-at: "inventory = Pipeline()"
:end-before: "findings = Pipeline()"
```

`edge` has its own `web-servers`, so its rules use that object and not the
global one. The global one is still used, through the global group
`dmz-hosts`.

## Rendering

`fireman.report` renders what the commands print. Every result is a pydantic
model, so the JSON and YAML carry all of it; the tables are
[rich](https://rich.readthedocs.io) `Table` objects to print with a `Console`,
or to put in your own layout. `report.label(rule_id)` is the one-line name the
tables use for a rule: `order_id 20`, or `web-in (order_id 20)` when it has a name.

**`to_json(report)`, `to_yaml(report)`**
: Any report model: a tuple of `PolicyFindings`, a `NameUsage`, or a tuple of
  `PlacedRequest`, `CoveredRequest` or `CoveredPath`. Fields keep model order.

**`to_table(findings)`**
: One row per finding.

**`to_usage_table(usage)`**
: Groups first, then rules.

**`to_place_table(placed)`, `to_covered_table(covered)`, `to_path_table(paths)`**
: See {doc}`placement`.

Reports are plain data, so you can filter or rebuild them before rendering.
The script keeps only the shadowed rules for the JSON:

```{literalinclude} ../../examples/api/usage_reports.py
:language: python
:start-at: "findings = Pipeline()"
```

The width of a table follows the terminal, as with the CLI; pass
`Console(width=...)` for a fixed width.

## Output

```text
web-servers seen from global: defined in global, kind address
  group dmz-hosts (global)
  rule edge/inbound/allow-admin-ssh via dmz-hosts
  rule edge/outbound/allow-updates via dmz-hosts
web-servers seen from edge: defined in edge, kind address
  rule edge/inbound/block-abusers
  rule edge/inbound/allow-web
  rule edge/inbound/allow-partner-https
  rule edge/inbound/block-scanners
  rule edge/inbound/allow-partner-api
KeyError: unknown name 'ntp'
KeyError: unknown firewall 'core'
== JSON, shadowed rules only
[
  {
    "firewall": "edge",
    "policy": "inbound",
    "findings": [
      {
        "rule": {
          "order_id": 40,
          "name": "block-scanners"
        },
        "anomaly": "shadowed",
        "related": [
          {
            "order_id": 20,
            "name": "allow-web"
          }
        ]
      }
    ],
    "cached": false
  }
]
== YAML, uses of dmz
scope: null
name: dmz
kind: address
groups:
- scope: null
  name: dmz-hosts
  via: null
rules:
- firewall: edge
  policy: inbound
  order_id: 60
  name: allow-admin-ssh
  via: dmz-hosts
- firewall: edge
  policy: outbound
  order_id: 20
  name: allow-updates
  via: dmz-hosts
- firewall: edge
  policy: outbound
  order_id: 30
  name: allow-web-out
  via: null
                                                Findings
┏━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Firewall ┃ Policy  ┃ Rule                              ┃ Anomaly        ┃ Related                     ┃
┡━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ edge     │ inbound │ allow-web (order_id 20)           │ generalization │ block-abusers (order_id 10) │
├──────────┼─────────┼───────────────────────────────────┼────────────────┼─────────────────────────────┤
│ edge     │ inbound │ allow-web (order_id 20)           │ correlated     │ block-abusers (order_id 10) │
├──────────┼─────────┼───────────────────────────────────┼────────────────┼─────────────────────────────┤
│ edge     │ inbound │ allow-partner-https (order_id 30) │ redundant      │ allow-web (order_id 20)     │
├──────────┼─────────┼───────────────────────────────────┼────────────────┼─────────────────────────────┤
│ edge     │ inbound │ block-scanners (order_id 40)      │ shadowed       │ allow-web (order_id 20)     │
├──────────┼─────────┼───────────────────────────────────┼────────────────┼─────────────────────────────┤
│ edge     │ inbound │ allow-partner-api (order_id 50)   │ redundant      │ allow-web (order_id 20)     │
└──────────┴─────────┴───────────────────────────────────┴────────────────┴─────────────────────────────┘
               Uses of web-servers (address, edge)
┏━━━━━━┳━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━┓
┃ Kind ┃ Where        ┃ Name                              ┃ Via ┃
┡━━━━━━╇━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━┩
│ rule │ edge/inbound │ block-abusers (order_id 10)       │     │
├──────┼──────────────┼───────────────────────────────────┼─────┤
│ rule │ edge/inbound │ allow-web (order_id 20)           │     │
├──────┼──────────────┼───────────────────────────────────┼─────┤
│ rule │ edge/inbound │ allow-partner-https (order_id 30) │     │
├──────┼──────────────┼───────────────────────────────────┼─────┤
│ rule │ edge/inbound │ block-scanners (order_id 40)      │     │
├──────┼──────────────┼───────────────────────────────────┼─────┤
│ rule │ edge/inbound │ allow-partner-api (order_id 50)   │     │
└──────┴──────────────┴───────────────────────────────────┴─────┘
```

In the YAML, `scope: null` means global, and `allow-web-out` uses `dmz`
directly: it is in its negated destinations.
