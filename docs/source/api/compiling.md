---
description: >-
  Compile a firewall estate in Python, classify every policy for shadowed and redundant rules, and map each finding back to your rule.
---

# Compiling and classifying

Compiling turns every rule into an exact set of packets and walks each policy
once, as described in {doc}`Concepts <../concepts>`. The result answers every question on
the later pages. This page compiles the sample estate, classifies it, and maps
each finding back to the rule you wrote.

The full script is below; it reads `estate.yaml` from the current directory.

:::{dropdown} `compiling.py`

```{literalinclude} ../../examples/api/compiling.py
:language: python
```

:::

:::{dropdown} `estate.yaml`

```{literalinclude} ../../examples/estate.yaml
:language: yaml
```

:::

## A BDD manager

Every traffic set lives in a `BDDManager`, which owns one
[oxidd](https://oxidd.net) BDD manager. `BDDManager()` is fine for most work; to
size it yourself, pass any of three keyword arguments:

**Nodes**
: The most BDD nodes the manager may hold. It is a ceiling, not an allocation,
  so a generous value costs nothing up front. Default `1 << 26`, the same as the CLI.

**Cache**
: Entries in the operation cache. Bigger can be faster on large estates, at
  the cost of memory. Default `1 << 20`, as in the CLI.

**Threads**
: Worker threads for oxidd. Default `1`, as in the CLI.

If a manager runs out of nodes, oxidd raises `oxidd.util.DDMemoryError`; give
it more `nodes`. `bdd.gc()` frees nodes no set uses any more and returns how
many it removed. Sets from different managers can never be combined, so build
everything that meets in one manager.

## Compile

```{literalinclude} ../../examples/api/compiling.py
:language: python
:start-at: "# The node count"
:end-before: "click.echo(\"== findings\")"
```

`Pipeline.run(*sources, bdd=...)` is `load` followed by
`compile_inventory(inventory, bdd)`. Call them separately
when you want to keep the inventory, compile it more than once, or compile one
you built or changed yourself. A policy gets one state per rule and, unless its
`default_action` is `unknown`, a last one for the default action.

`compile_inventory` returns a `CompiledInventory`. Its mappings are read-only:

**Policies**
: A `CompiledPolicy` per `(firewall, policy)` key, in inventory order.

**Rules**
: The `Rule` models per key, sorted by `order_id`, so `rules[key][i]` is the
  rule behind `policies[key].states[i]`.

**Catalogs**
: A `Catalog` per scope, keyed by firewall name or `None` for global: each
  object's traffic set in `sets`, names sharing a set in `by_set`, and who uses
  each name in `used_by_group` and `used_by_rule`.

**BDD**
: The manager every set was built in, for building more sets that meet them.

It also has `request()`, `path_request()` and `path_coverage()`, covered in {doc}`placement`.

## Classify and map back to rules

`CompiledPolicy.classify()` returns a tuple of `Finding` models, in rule
order. A finding names its rule and its `related` rules by
`RuleId(order_id, name)`, never by position, and the `RuleId` model is
hashable, so a dict maps it straight back to the `Rule` model you wrote:

```{literalinclude} ../../examples/api/compiling.py
:language: python
:start-at: "click.echo(\"== findings\")"
:end-before: "click.echo(\"== the walk"
```

The helpers it uses (`report.label` names a rule the way the tables do):

```{literalinclude} ../../examples/api/compiling.py
:language: python
:start-at: "def describe"
:end-before: "# The node count"
```

`Anomaly` is a string enum (`shadowed`, `redundant`, `correlated`,
`generalization`, `empty`), so compare with `is` or print `.value`. A rule
can have several findings, such as `generalization` with `correlated`, while an
`empty` rule gets that one only. The
default action is never classified and never appears in `related`.

## The walk itself

`policy.states` holds one `State` per rule, plus a last one for the default
action (none when it is `unknown`). Each keeps its `rule` (a `TrafficRule`), its `id` (the `RuleId` reports
use) and four traffic sets: `accept` and `deny` so far, what this rule decided
(`effective`), and what is still unmatched (`residual`). An empty `effective`
means the rule never fires.

```{literalinclude} ../../examples/api/compiling.py
:language: python
:start-at: "click.echo(\"== the walk"
:end-before: "click.echo(\"== catalogs\")"
```

## Catalogs

A catalog answers "what does this object match?" without any rule. Address
sets are on the source axis:

```{literalinclude} ../../examples/api/compiling.py
:language: python
:start-at: "click.echo(\"== catalogs\")"
```

Note the scopes: the global `dmz-hosts` excludes all three global web servers,
while `edge`'s own `web-servers` is just two.

## Output

```text
== compiled policies
edge/inbound: 6 rules, 7 states
edge/outbound: 4 rules, 5 states
edge/inbound with an unknown default action: 6 states
== findings
edge/inbound: 5 finding(s)
  generalization allow-web (order_id 20): accept any -> web-servers : web
                 related: block-abusers (order_id 10)
  correlated     allow-web (order_id 20): accept any -> web-servers : web
                 related: block-abusers (order_id 10)
  redundant      allow-partner-https (order_id 30): accept 203.0.113.0/24 -> web-servers : {"protocol":6,"ports":[443,443]}
                 related: allow-web (order_id 20)
  shadowed       block-scanners (order_id 40): deny 192.0.2.0/24 -> web-servers : web
                 related: allow-web (order_id 20)
  redundant      allow-partner-api (order_id 50): accept partner-api -> web-servers : web
                 related: allow-web (order_id 20)
  shadowed: ['block-scanners (order_id 40)']
edge/outbound: 0 finding(s)
== the walk of edge/inbound
  block-abusers (order_id 10) deny   198.51.100.0/24 -> 192.168.10.10/31 : tcp 80, tcp 443
  allow-web (order_id 20) accept 0.0.0.0/1, 128.0.0.0/2, 192.0.0.0/6 (+21 more) -> 192.168.10.10/31 : tcp 80, tcp 443
  allow-partner-https (order_id 30) accept never fires
  block-scanners (order_id 40) deny   never fires
  allow-partner-api (order_id 50) accept never fires
  allow-admin-ssh (order_id 60) accept 10.1.0.0/16 -> 192.168.10.0/29, 192.168.10.8/31, 192.168.10.13/32 (+5 more) : tcp 22
  default action takes the rest: 5 row(s)
== catalogs
global dmz-hosts sources: 192.168.10.0/29, 192.168.10.8/31, 192.168.10.13/32 (+5 more)
edge web-servers sources: 192.168.10.10/31
global dns services: tcp 53, udp 53
rules using global lan: ['edge/inbound/60', 'edge/outbound/10', 'edge/outbound/30', 'edge/outbound/40']
```

`allow-web` decides everything to the web servers except `198.51.100.0/24`,
which `block-abusers` took first; the formatter writes that as 24 prefixes.
`allow-partner-https` and `allow-partner-api` never fire because `allow-web`
already accepts their traffic, so both are redundant.

## What `run` does

```mermaid
sequenceDiagram
    participant You
    participant Pipeline
    participant Compiler as compile_inventory
    participant Resolver as name resolver
    participant Policy as CompiledPolicy

    You->>Pipeline: run(source, bdd=bdd)
    Pipeline->>Pipeline: load(source) → Inventory
    Pipeline->>Compiler: compile_inventory(inventory, bdd)
    loop each firewall, each policy
        loop each rule, by order_id
            Compiler->>Resolver: traffic(firewall, rule)
            Resolver-->>Compiler: TrafficSet (names cached per scope)
        end
        Compiler->>Policy: CompiledPolicy(bdd, TrafficRules, default_action)
        Policy->>Policy: walk rules into states
    end
    Compiler->>Resolver: one catalog per scope
    Compiler-->>Pipeline: CompiledInventory
    Pipeline-->>You: CompiledInventory
    You->>Policy: classify()
    Policy-->>You: Finding tuple
```

## The result models

`classify`, `place` and `coverage` return frozen pydantic models from
`fireman.model`, so they dump to JSON and compare by value.

```mermaid
classDiagram
    direction LR
    class Finding {
        rule: RuleId
        anomaly: Anomaly
        related: RuleId[]
    }
    class Anomaly {
        <<enumeration>>
        SHADOWED
        REDUNDANT
        CORRELATED
        GENERALIZATION
        EMPTY
    }
    class RuleId {
        order_id: int | None
        name: str | None
    }
    class Placement {
        action: accept | deny
        granted: Decision[]
        missing: Decision[]
        options: Insert or Widen[]
    }
    class Coverage {
        action: accept | deny
        covered: bool
        granted: Decision[]
        missing: Decision[]
    }
    class Decision {
        rule: RuleId | None
        traffic: FormattedTraffic[]
    }
    class Insert {
        kind = insert
        after: RuleId | None
        before: RuleId | None
        overrides: RuleId[]
        left: FormattedTraffic[]
    }
    class Widen {
        kind = widen
        rule: RuleId
        overrides: RuleId[]
        left: FormattedTraffic[]
    }
    Finding --> Anomaly
    Finding --> RuleId
    Placement *-- Decision
    Placement *-- Insert
    Placement *-- Widen
    Coverage *-- Decision
    Decision --> RuleId
    Insert --> RuleId
    Widen --> RuleId
```

`RuleId()`, with both fields `None`, is the default action. A `Decision` with
`rule=None` is traffic no rule decides, possible only when the policy's
`default_action` is `unknown`.
