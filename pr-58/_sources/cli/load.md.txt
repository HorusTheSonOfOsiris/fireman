---
description: >-
  Load firewall policies from YAML or JSON files into a workspace with fireman load, which checks everything and lists every problem at once.
---

# fireman load

`load` reads your estate, checks all of it, and stores it as a workspace that
every other command reads. It is the only command that takes input files, so you
run it once, and again whenever the files change. If anything is wrong it lists
every problem, exits 1 and stores nothing.

## Synopsis

```text
fireman load [--name WORKSPACE] [--source MODULE.FUNC]... [--format table|json|yaml] [FILES]...
```

| Option                 | Meaning                                                                                                    | Default   |
| ---------------------- | ---------------------------------------------------------------------------------------------------------- | --------- |
| `FILES`                | YAML (`.yaml`, `.yml`) or JSON (`.json`) files; merged in order                                            |           |
| `--source MODULE.FUNC` | Import the module `MODULE` and call `FUNC()`, which returns a `Source`; repeatable                         |           |
| `--name WORKSPACE`     | Workspace to store into; replaces one with the same name                                                   | `default` |
| `--format FORMAT`      | How problems are shown: `table` on stderr, or `json` or `yaml` on stdout (`[]` when the load succeeds)     | `table`   |

Give at least one file or `--source`. The file format is in {doc}`../input-format`.

## Examples

Save the sample estate as `estate.yaml`:

:::{dropdown} `estate.yaml`

```{literalinclude} ../../examples/estate.yaml
:language: yaml
```

:::

Then load it:

```sh
fireman load estate.yaml
```

```text
Loaded workspace 'default': 1 firewalls, 2 policies, 10 rules, 10 objects.
```

The counts cover every scope: the 10 objects are the 9 global ones plus `edge`'s
own `web-servers`.

Keep a second copy under another name, for example to compare a change:

```sh
fireman load estate.yaml --name lab
```

```text
Loaded workspace 'lab': 1 firewalls, 2 policies, 10 rules, 10 objects.
```

Several files are merged into one estate, so objects can live in one file and
firewalls in others: `fireman load objects.yaml edge.yaml core.yaml`.

## A failing load

Here is a copy of the estate, `bad.yaml`, with two typos: `allow-admin-ssh` uses
`dmz-host` instead of `dmz-hosts`, and `allow-dns` asks for a service `ntp`
that doesn't exist.

```sh
fireman load bad.yaml
```

```text
                                                        Problems
┏━━━━━━━━━━━━━━━┳━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Scope         ┃ Kind ┃ Name                          ┃ Field        ┃ Problem                                        ┃
┡━━━━━━━━━━━━━━━╇━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ edge/inbound  │ rule │ allow-admin-ssh (order_id 60) │ destinations │ unknown address name or invalid address        │
│               │      │                               │              │ 'dmz-host'                                     │
├───────────────┼──────┼───────────────────────────────┼──────────────┼────────────────────────────────────────────────┤
│ edge/outbound │ rule │ allow-dns (order_id 10)       │ services     │ unknown service name 'ntp'                     │
└───────────────┴──────┴───────────────────────────────┴──────────────┴────────────────────────────────────────────────┘
2 problems; nothing was loaded.
```

Each row is one problem: its scope, its kind (`rule`, `address`, `service`, and
so on), its name, the field and the message. A rule is named `web (order_id 10)`.
An item without a name shows its position instead, as `index 1`, counted from 0
in its section. The last line counts the problems. The table and that line
both go to stderr. The exit code is 1, and the `default` workspace still holds
the last good load.

Names are only checked once every item is valid on its own. With a typo in a
field value, say `action: drop` in place of both `deny`s, you get those first,
and the table lists only them:

```text
                                              Problems
┏━━━━━━━━━━━━━━┳━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Scope        ┃ Kind ┃ Name                         ┃ Field  ┃ Problem                            ┃
┡━━━━━━━━━━━━━━╇━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ edge/inbound │ rule │ block-abusers (order_id 10)  │ action │ Input should be 'accept' or 'deny' │
├──────────────┼──────┼──────────────────────────────┼────────┼────────────────────────────────────┤
│ edge/inbound │ rule │ block-scanners (order_id 40) │ action │ Input should be 'accept' or 'deny' │
└──────────────┴──────┴──────────────────────────────┴────────┴────────────────────────────────────┘
2 problems; nothing was loaded.
```

A row with no kind is about a scope rather than one item: a group, an override,
a cycle, or a policy whose parts state different default actions.
[Load errors](../input-format.md#load-errors) lists the three stages and their
messages.

For a script, `--format json` prints the same problems on stdout instead, as a
list. Stdout holds nothing else, so it can be piped straight into a reader:

```sh
fireman load bad.yaml --format json
```

```json
[
  {
    "resource": "rules",
    "index": null,
    "loc": [
      "destinations"
    ],
    "message": "unknown address name or invalid address 'dmz-host'",
    "scope": "edge/inbound",
    "order_id": 60,
    "name": "allow-admin-ssh"
  },
  {
    "resource": "rules",
    "index": null,
    "loc": [
      "services"
    ],
    "message": "unknown service name 'ntp'",
    "scope": "edge/outbound",
    "order_id": 10,
    "name": "allow-dns"
  }
]
```

Each object has the `scope`, the `name` (`null` when the item has none), a rule's
`order_id` (`null` for other items), the `loc` path to the field as a list, the
`message`, and `index`. `index` is the item's position from 0 for a problem
with one item, and `null` for any other, such as a cross-check problem. To print one line per problem with `jq`:

```sh
fireman load bad.yaml --format json | jq -r '.[] | "\(.scope) \(.name) \(.loc | join(".")): \(.message)"'
```

```text
edge/inbound allow-admin-ssh destinations: unknown address name or invalid address 'dmz-host'
edge/outbound allow-dns services: unknown service name 'ntp'
```

On success, `--format json` prints `[]` on stdout, and the "Loaded workspace"
line goes to stderr.

## Your own formats

`--source MODULE.FUNC` loads anything you can read from Python: a CSV export, a
vendor's XML, an API. It is a dotted path, like an import: `MODULE` is a module
and `FUNC` a function in it that returns a `Source`. The current folder is on the
import path, so `sources.py` here is `sources`; an installed package or one on
`PYTHONPATH` works too (`mypkg.sources.dc`). It mixes with `FILES`, and Fireman
watches the module's file, and the data files its resources declare, for the
stale-source warning. Every `--source` is read before `FILES`, each group in the
order given, so a file's items come after the sources' (see
[merge order](../extending/sources.md#merge-order)). A crash in your function or file is reported
as `Error: --source MODULE.FUNC: ValueError: message`, exit 1. {doc}`../extending/index` shows how to write one.

```sh
fireman load objects.yaml --source sources.dc_rules
```

When it stores the workspace, Fireman hashes every file it watches: `FILES`, each
`--source` module and the data files its resources declare. If one can't be read
then, say a declared file that doesn't exist or is a folder, the load stops with
`Error: cannot read recorded file '/path/to/hosts.csv': No such file or directory`,
exit 1, and stores nothing. Later on, a watched file that can't be read counts
as changed, so commands warn and carry on.

## Common errors

These exit 2 and store nothing.

| Message                                                                                          | Cause                        |
| ------------------------------------------------------------------------------------------------ | ---------------------------- |
| `Give at least one file or --source`                                                             | No input given               |
| `Invalid value for '[FILES]...': File 'missing.yaml' does not exist.`                            | A file path is wrong         |
| `Invalid value for '--source': 'sources.py:estate' must look like MODULE.FUNC`                   | Not a dotted path            |
| `Invalid value for '--source': no module named 'sources'`                                        | The module is not importable |
| `Invalid value for '--name': name must not start or end with whitespace or contain a line break` | A bad workspace name         |
