---
description: >-
  Find every group and rule that uses an address, service or group name with fireman usage, so you know what a change to it will touch.
---

# fireman usage

`usage` lists every group and rule that uses a name, either directly or through
groups at any depth, so you know what a change to an object will touch. It
follows the same [lookup rules](../concepts.md#scopes-and-name-lookup) as
rules do: a name is looked up globally, or from one firewall with
`--firewall`. Nothing is compiled, so it is quick on any estate.

## Synopsis

```text
fireman usage NAME [--firewall FW] [--name WORKSPACE] [--format table|json|yaml]
```

| Option             | Meaning                                                                      | Default   |
| ------------------ | ---------------------------------------------------------------------------- | --------- |
| `NAME`             | Address, FQDN, service or group name                                         |           |
| `--firewall FW`    | Look `NAME` up from this firewall: its own object first, then the global one | global    |
| `--name WORKSPACE` | Workspace to read                                                            | `default` |
| `--format`         | `table`, `json` or `yaml`                                                    | `table`   |

## Examples

Load the sample estate first (`fireman load estate.yaml`):

:::{dropdown} `estate.yaml`

```{literalinclude} ../../examples/estate.yaml
:language: yaml
```

:::

The sample estate defines `web-servers` twice: globally, and again in `edge`.
Each definition has its own users. The global one:

```sh
fireman usage web-servers
```

```text
                Uses of web-servers (address, global)
┏━━━━━━━┳━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━┓
┃ Kind  ┃ Where         ┃ Name                          ┃ Via       ┃
┡━━━━━━━╇━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━┩
│ group │ global        │ dmz-hosts                     │           │
├───────┼───────────────┼───────────────────────────────┼───────────┤
│ rule  │ edge/inbound  │ allow-admin-ssh (order_id 60) │ dmz-hosts │
├───────┼───────────────┼───────────────────────────────┼───────────┤
│ rule  │ edge/outbound │ allow-updates (order_id 20)   │ dmz-hosts │
└───────┴───────────────┴───────────────────────────────┴───────────┘
```

The global group `dmz-hosts` excludes it, and two rules use that group, so they
reach `web-servers` **via** `dmz-hosts`. An empty **Via** means a direct use.
`edge`'s own `web-servers` is a different object:

```sh
fireman usage web-servers --firewall edge
```

```text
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

With `--firewall`, a name `edge` doesn't define falls back to the global one,
just as in `edge`'s rules. As YAML, `scope: null` means global:

```sh
fireman usage dmz --format yaml
```

<!-- prettier-ignore -->
```yaml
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
```

## Common errors

Both exit 2.

| Message                                                   | Cause                             |
| --------------------------------------------------------- | --------------------------------- |
| `Invalid value for 'NAME': unknown name 'nope'`           | No such name in that scope        |
| `Invalid value for '--firewall': unknown firewall 'core'` | No such firewall in the workspace |
