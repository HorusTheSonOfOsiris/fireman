---
description: >-
  Clear a Fireman workspace or the whole findings cache with fireman cache clear. It is housekeeping: the cache never goes stale.
---

# fireman cache

`cache clear` deletes what Fireman has stored in `.fireman/fireman.db` in the
current directory: one workspace, or the whole database with every workspace
and all cached findings. This is housekeeping. The findings cache can't go
stale (see {doc}`fireman classify <classify>`), so you never need to clear it for correct results.

## Synopsis

```text
fireman cache clear [--name WORKSPACE] [--yes]
```

| Option             | Meaning                                          | Default            |
| ------------------ | ------------------------------------------------ | ------------------ |
| `--name WORKSPACE` | Delete only this workspace; cached findings stay | the whole database |
| `--yes`            | Don't ask for confirmation                       | ask                |

## Examples

With `default` and `lab` loaded from the sample estate, drop `lab` only:

:::{dropdown} `estate.yaml`

```{literalinclude} ../../examples/estate.yaml
:language: yaml
```

:::

```sh
fireman cache clear --name lab --yes
```

```text
Workspace 'lab' cleared.
```

A name that isn't loaded is an error, with exit 2:

```text
Usage: fireman cache clear [OPTIONS]
Try 'fireman cache clear --help' for help.

Error: Invalid value for '--name': no workspace 'lab'
```

Delete everything. Without `--yes` it asks first:

```sh
fireman cache clear
```

```text
Delete what is stored? [y/N]: y
Cache cleared.
```

Answering anything but `y` prints `Aborted!` and exits 1. Afterwards no
workspace is left, so the other commands ask you to load again:

```sh
fireman classify
```

```text
Usage: fireman classify [OPTIONS]
Try 'fireman classify --help' for help.

Error: no workspace 'default'; run `fireman load` first
```
