---
description: >-
  Run a firewall rule audit with fireman classify: report shadowed, redundant, correlated, generalization and empty rules, with the rules causing them.
---

# fireman classify: find shadowed and redundant rules

`classify` walks every policy of a workspace and reports each rule that is
shadowed, redundant, correlated, a generalization or empty, together with the
rules that cause it. {doc}`Concepts <../concepts>` explains each anomaly. Clean policies
have no rows in the table. Findings are cached per firewall, so a second run on
an unchanged estate skips the work.

## Synopsis

```text
fireman classify [--name WORKSPACE] [--format table|json|yaml] [--no-cache] [--no-style]
```

| Option             | Meaning                                                                                                                                                      | Default   |
| ------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------- |
| `--name WORKSPACE` | Workspace to read                                                                                                                                            | `default` |
| `--format`         | `table`, `json` or `yaml`                                                                                                                                    | `table`   |
| `--no-cache`       | Recompute every firewall and refresh the cache                                                                                                               | off       |
| `--no-style`       | Print the table without colours or bold, with plain box characters. Use it when your pager shows the table as junk. On Windows a paged table is always plain | off       |

## Examples

With the sample estate loaded (`fireman load estate.yaml`):

:::{dropdown} `estate.yaml`

```{literalinclude} ../../examples/estate.yaml
:language: yaml
```

:::

```sh
fireman classify
```

```text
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
0 of 1 firewall from cache
```

The last line goes to stderr (see [the cache](#the-cache)). One row per finding,
in rule order. Read it as "_Rule_ is _Anomaly_ because of _Related_":

- `allow-web` accepts the web traffic that `block-abusers` already denies for
  one range. It contains that rule entirely, so it is both a generalization and
  correlated: the usual "exception first" pattern.
- `allow-partner-https` and `allow-partner-api` only allow what `allow-web`
  already allows: redundant.
- `block-scanners` would deny traffic that `allow-web` has already accepted: it
  never fires and is shadowed.

The same findings as YAML, with the clean `outbound` policy listed too:

```sh
fireman classify --format yaml
```

<!-- prettier-ignore -->
```yaml
- firewall: edge
  policy: inbound
  findings:
  - rule:
      order_id: 20
      name: allow-web
    anomaly: generalization
    related:
    - order_id: 10
      name: block-abusers
  - rule:
      order_id: 20
      name: allow-web
    anomaly: correlated
    related:
    - order_id: 10
      name: block-abusers
  - rule:
      order_id: 30
      name: allow-partner-https
    anomaly: redundant
    related:
    - order_id: 20
      name: allow-web
  - rule:
      order_id: 40
      name: block-scanners
    anomaly: shadowed
    related:
    - order_id: 20
      name: allow-web
  - rule:
      order_id: 50
      name: allow-partner-api
    anomaly: redundant
    related:
    - order_id: 20
      name: allow-web
  cached: false
- firewall: edge
  policy: outbound
  findings: []
  cached: false
```

Each policy carries `cached`: `true` when its firewall's findings came from the
cache, `false` when they were just computed (the run above is a first run).
`--format json` gives the same structure. A rule without a name has
`name: null` and is labelled `order_id 30` in the table.

## The cache

Each firewall's findings are stored under a digest of the Fireman version, the
global objects and that firewall, its policies' `default_action` included.
Change any of them and the firewall is recomputed; the rest come from the cache. The
findings are the same either way, so you never need to clear it for correctness.
After the report, a line on stderr says how many of the workspace's firewalls
were reused, for example `1 of 1 firewall from cache`; with `--no-cache` it
reads `0 of 1 firewall from cache`. Every firewall counts, including one with
no policies, and a workspace with none prints `0 of 0 firewalls from cache`.
Stdout stays clean, so JSON and YAML still parse.
`--no-cache` forces a full recompute and refreshes the stored findings, and
{doc}`cache` deletes them.

## Common errors

| Message                                                                                  | Exit | Cause                                         |
| ---------------------------------------------------------------------------------------- | ---- | --------------------------------------------- |
| ``no workspace 'lab'; run `fireman load` first``                                         | 2    | Nothing loaded under that name here           |
| ``workspace 'default' no longer validates (fireman changed?); run `fireman load` again`` | 2    | Stored by an older Fireman                    |
| `BDD ran out of nodes (...); raise --bdd-nodes, e.g. ...`                                | 1    | See [global options](index.md#global-options) |
