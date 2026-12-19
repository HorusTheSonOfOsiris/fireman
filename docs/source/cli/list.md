---
description: >-
  List the firewalls, policies and rules in a loaded workspace with fireman list, including each rule's action, sources and services.
---

# fireman list

`list` shows what a workspace holds: `list firewalls` gives each firewall with
its policy and rule counts, `list policies` gives each policy with its rule
count and default action, and `list rules` gives the rules of one policy in order. It only reads
the stored workspace, so nothing is compiled and it is quick on any estate.

## Synopsis

```text
fireman list firewalls [--name WORKSPACE]
fireman list policies [--name WORKSPACE]
fireman list rules --firewall FW --policy POL [--expand] [--no-style] [--name WORKSPACE]
```

| Option             | Meaning                                                                                                                                                                         | Default   |
| ------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------- |
| `--name WORKSPACE` | Workspace to read                                                                                                                                                               | `default` |
| `--firewall FW`    | `list rules` only: firewall that owns the policy (required)                                                                                                                     |           |
| `--policy POL`     | `list rules` only: policy whose rules to list (required)                                                                                                                        |           |
| `--expand`         | `list rules` only: also show each rule's action, sources, destinations and services                                                                                             |           |
| `--no-style`       | `list rules` only: print the table without colours or bold, with plain box characters. Use it when your pager shows the table as junk. On Windows a paged table is always plain |           |

The subcommands print a table. There is no `--format` option. A rules table taller than the
terminal opens in your pager, as described under {ref}`output-formats`.

## Examples

Load the sample estate first (`fireman load estate.yaml`):

:::{dropdown} `estate.yaml`

```{literalinclude} ../../examples/estate.yaml
:language: yaml
```

:::

One row per firewall:

```sh
fireman list firewalls
```

```text
           Firewalls
┏━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━┓
┃ Firewall ┃ Policies ┃ Rules ┃
┡━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━┩
│ edge     │ 2        │ 10    │
└──────────┴──────────┴───────┘
```

One row per policy, grouped by firewall:

```sh
fireman list policies
```

```text
                    Policies
┏━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━┳━━━━━━━━━━━━━━━━┓
┃ Firewall ┃ Policy   ┃ Rules ┃ Default action ┃
┡━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━╇━━━━━━━━━━━━━━━━┩
│ edge     │ inbound  │ 6     │ deny           │
├──────────┼──────────┼───────┼────────────────┤
│ edge     │ outbound │ 4     │ deny           │
└──────────┴──────────┴───────┴────────────────┘
```

The rules of one policy, in `order_id` order, with names only:

```sh
fireman list rules --firewall edge --policy inbound
```

```text
     Rules of edge/inbound
┏━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━┓
┃ Order ┃ Name                ┃
┡━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━┩
│ 10    │ block-abusers       │
├───────┼─────────────────────┤
│ 20    │ allow-web           │
├───────┼─────────────────────┤
│ 30    │ allow-partner-https │
├───────┼─────────────────────┤
│ 40    │ block-scanners      │
├───────┼─────────────────────┤
│ 50    │ allow-partner-api   │
├───────┼─────────────────────┤
│ 60    │ allow-admin-ssh     │
└───────┴─────────────────────┘
```

With `--expand`, each rule also shows its action and matches. A negated list is
prefixed with `not`, and a service entry is written as its protocol and ports
(`tcp 443`, `udp 1000-2000`, `icmp type 8 code 0`), or as the protocol alone
(`gre`, or its number when unnamed); a service name is shown as written:

```sh
fireman list rules --firewall edge --policy inbound --expand
```

```text
                               Rules of edge/inbound
┏━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━┳━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━┳━━━━━━━━━━┓
┃ Order ┃ Name                ┃ Action ┃ Sources         ┃ Destinations ┃ Services ┃
┡━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━╇━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━╇━━━━━━━━━━┩
│ 10    │ block-abusers       │ deny   │ 198.51.100.0/24 │ web-servers  │ web      │
├───────┼─────────────────────┼────────┼─────────────────┼──────────────┼──────────┤
│ 20    │ allow-web           │ accept │ any             │ web-servers  │ web      │
├───────┼─────────────────────┼────────┼─────────────────┼──────────────┼──────────┤
│ 30    │ allow-partner-https │ accept │ 203.0.113.0/24  │ web-servers  │ tcp 443  │
├───────┼─────────────────────┼────────┼─────────────────┼──────────────┼──────────┤
│ 40    │ block-scanners      │ deny   │ 192.0.2.0/24    │ web-servers  │ web      │
├───────┼─────────────────────┼────────┼─────────────────┼──────────────┼──────────┤
│ 50    │ allow-partner-api   │ accept │ partner-api     │ web-servers  │ web      │
├───────┼─────────────────────┼────────┼─────────────────┼──────────────┼──────────┤
│ 60    │ allow-admin-ssh     │ accept │ lan             │ dmz-hosts    │ ssh      │
└───────┴─────────────────────┴────────┴─────────────────┴──────────────┴──────────┘
```

To read another workspace, pass `--name`, as with every command:

```sh
fireman list firewalls --name lab
```

## Common errors

Exits 2 for an unknown workspace, firewall or policy.

| Message                                                                           | Cause                                       |
| --------------------------------------------------------------------------------- | ------------------------------------------- |
| ``Error: no workspace 'nope'; run `fireman load` first``                          | No workspace with that name                 |
| ``Error: Invalid value for '--firewall': unknown firewall 'nope'``                | No firewall with that name in the workspace |
| ``Error: Invalid value for '--policy': unknown policy 'nope' in firewall 'edge'`` | No policy with that name in the firewall    |
