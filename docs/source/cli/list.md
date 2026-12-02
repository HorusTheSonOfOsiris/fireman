# fireman list

`list` shows what a workspace holds: `list firewalls` gives each firewall with
its policy and rule counts, and `list policies` gives each policy with its rule
count. It only reads the stored workspace, so nothing is compiled and it is
quick on any estate.

## Synopsis

```text
fireman list firewalls [--name WORKSPACE]
fireman list policies [--name WORKSPACE]
```

| Option             | Meaning           | Default   |
| ------------------ | ----------------- | --------- |
| `--name WORKSPACE` | Workspace to read | `default` |

Both subcommands print a table. There is no `--format` option.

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
┏━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━┓
┃ Firewall ┃ Policy   ┃ Rules ┃
┡━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━┩
│ edge     │ inbound  │ 6     │
│ edge     │ outbound │ 4     │
└──────────┴──────────┴───────┘
```

To read another workspace, pass `--name`, as with every command:

```sh
fireman list firewalls --name lab
```

## Common errors

Exits 2.

| Message                                                     | Cause                             |
| ----------------------------------------------------------- | --------------------------------- |
| ``Error: no workspace 'nope'; run `fireman load` first``    | No workspace with that name       |
