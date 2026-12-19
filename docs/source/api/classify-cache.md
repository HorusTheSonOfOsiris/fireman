---
description: >-
  Classify firewall policies from Python with Pipeline.classify, reusing cached findings so unchanged firewalls are not compiled again.
---

# Classifying with the cache

`Pipeline.classify` is what `fireman classify` runs: it classifies every policy
of a loaded inventory and returns a `Classification` with `policies` (one
`PolicyFindings(firewall, policy, findings)` per policy, in inventory order,
clean policies included) and `cached` (the firewalls reused from the cache). The
report functions take `result.policies`. Unlike
{doc}`compiling` by hand, it compiles one firewall at a time and can skip
firewalls whose findings are already cached.

The full script is below; it reads `estate.yaml` and `branch.json` from the
current directory, so the estate has two firewalls, `edge` and `branch`.

:::{dropdown} `classify_cache.py`

```{literalinclude} ../../examples/api/classify_cache.py
:language: python
```

:::

:::{dropdown} `estate.yaml`

```{literalinclude} ../../examples/estate.yaml
:language: yaml
```

:::

:::{dropdown} `branch.json`

```{literalinclude} ../../examples/api/branch.json
:language: json
```

:::

## One manager per firewall

```python
pipeline.classify(inventory, make_bdd=make_bdd, store=None, reuse=True)
```

`make_bdd` is a factory, not a manager: any callable that returns a fresh
`BDDManager`: the class itself, or `functools.partial(BDDManager, nodes=1 << 28)`
to size it. Each firewall that has to be compiled gets its own
manager, built from an inventory of just the global objects and that firewall.
Dead nodes are collected after compiling, the policies are classified, and the
manager is dropped before the next firewall starts. Firewalls never share rules
or objects with each other, so nothing is lost, and peak memory is that of the
largest firewall rather than the whole estate.

Each `PolicyFindings` has a `cached` flag: `True` when its firewall's findings
were read from the store, `False` when they were just computed. The script
prints it per policy:

```{literalinclude} ../../examples/api/classify_cache.py
:language: python
:start-at: "def run("
:end-before: "pipeline = Pipeline()"
```

`classify` returns a `Classification` model: `policies` holds the
`PolicyFindings` in inventory order, and `cached` names the firewalls read from
the store, also in inventory order. A firewall without policies has no
`PolicyFindings` to carry the flag, but it still shows up in `cached`.
`fireman classify` uses it for its `N of M firewalls from cache` line.

```python
result = pipeline.classify(inventory, make_bdd=make_bdd, store=store)
result.policies  # one PolicyFindings per policy
result.cached  # ("edge", "branch") on a second run
```

## The store

`Store(root)` is the SQLite findings cache, in `root / "fireman.db"`. The
default root is `.fireman` relative to the current directory, which is where
the CLI keeps it; the database is created on first use. Like `.venv`, it
belongs to the folder you work in, so each project folder has its own. The same
database also holds the CLI's workspaces.

The pipeline asks `store.digests(inventory)` once for every
firewall (`store.digest(inventory, firewall)` gives one), each a
SHA-256 over:

- the Fireman version,
- the global objects,
- that firewall: its own objects and every policy, with its `default_action`, and rule.

Other firewalls are not part of it, so changing one firewall leaves the others
cached. A digest already in the store is a hit and its findings are reused, marked
`cached=True`; the rest are compiled, and only those are saved (never with
`cached=True`, so the flag only says how a result reached you). A stored row that no longer
fits the current models counts as a miss and is overwritten. Since the digest
covers every input, the cache can't go stale; deleting it is only housekeeping.

```{literalinclude} ../../examples/api/classify_cache.py
:language: python
:start-at: "pipeline = Pipeline()"
:end-before: "    # Drop the shadowed rule"
```

The script keeps its store in a temporary folder, so every run starts empty.
`store.findings(digest)` reads one firewall's cached findings back, or `None`.

## A changed firewall, and forcing a rerun

The script then removes `block-test-net` from `branch` by building a new
inventory from the models (constructing the `Policy` and `Inventory` models
validates them again), and classifies that:

```{literalinclude} ../../examples/api/classify_cache.py
:language: python
:start-at: "    # Drop the shadowed rule"
```

`reuse=False` skips the lookups, compiles every firewall and saves them all,
refreshing the cache, as `fireman classify --no-cache` does. With
`store=None` nothing is read or written. `store.clear(name)` deletes one
workspace only and returns whether it existed; `store.clear_all()` deletes the
database file, cached findings and every workspace.

## Output

```text
edge: cached findings None
branch: cached findings None
first run: cached none; findings: edge/inbound 5, edge/outbound 0, branch/outbound 1
second run: cached edge/inbound, edge/outbound, branch/outbound; findings: edge/inbound 5, edge/outbound 0, branch/outbound 1
  cached for branch: block-test-net shadowed
branch edited: cached edge/inbound, edge/outbound; findings: edge/inbound 5, edge/outbound 0, branch/outbound 0
reuse=False: cached none; findings: edge/inbound 5, edge/outbound 0, branch/outbound 0
no store: cached none; findings: edge/inbound 5, edge/outbound 0, branch/outbound 0
```

The second run compiles nothing: every policy is cached. After the edit only `branch` is compiled, and
its shadowed rule is gone.

:::{note}
The digest includes the Fireman version, not the analysis code. If you change
Fireman itself, use `reuse=False` or clear the store.
:::

## What `classify` does

```mermaid
sequenceDiagram
    participant You
    participant Pipeline
    participant Store
    participant Factory as make_bdd
    participant Core as compile_inventory

    You->>Pipeline: classify(inventory, make_bdd, store)
    Pipeline->>Store: digests(inventory)
    loop each firewall
        Pipeline->>Store: findings(digest)
        alt hit
            Store-->>Pipeline: cached PolicyFindings
        else miss
            Store-->>Pipeline: None
            Note over Pipeline: firewall marked to compile
        end
    end
    loop each missed firewall, one at a time
        Pipeline->>Factory: make_bdd()
        Factory-->>Pipeline: fresh BDDManager
        Pipeline->>Core: compile_inventory(global objects + this firewall, bdd)
        Core-->>Pipeline: CompiledInventory
        Pipeline->>Pipeline: bdd.gc(), classify() each policy
        Note over Pipeline: manager dropped
    end
    Pipeline->>Store: save(missed digests → findings)
    Pipeline-->>You: Classification(policies, cached)
```

To print the findings as a table, JSON or YAML, see {doc}`usage-reports`.
