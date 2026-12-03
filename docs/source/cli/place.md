---
description: >-
  Find where a new firewall rule should go: fireman place ranks positions to insert it, or existing rules to widen, without changing the policy.
---

# fireman place: where should a new firewall rule go?

`place` answers "I need this traffic allowed (or blocked): where does the rule
go?". It checks each request against one policy as it stands, shows which rules
already give it the action you want and which don't, and lists ranked ways to
fix the rest: insert a new rule somewhere in a band of positions, or widen an
existing rule. It changes nothing. Only the chosen policy is compiled, and the
findings cache is not used.

## Synopsis

```text
fireman place --firewall FW --policy P [--action accept|deny]
              (--src V... --dst V... SERVICE... | --requests FILE)
              [--name WORKSPACE] [--no-implicit-deny] [--format table|json|yaml]
```

| Option                                   | Meaning                                                        | Default   |
| ---------------------------------------- | -------------------------------------------------------------- | --------- |
| `--firewall FW`                          | Firewall that owns the policy (required)                       |           |
| `--policy P`                             | Policy to check against (required)                             |           |
| `--action accept\|deny`                  | Action wanted; a request's own `action` wins                   |           |
| `--src V`                                | Source: a name, `any` or an address literal; repeatable        |           |
| `--dst V`                                | Destination, like `--src`; repeatable                          |           |
| `--service V`                            | Service name or `any`; repeatable                              |           |
| `--tcp PORT`, `--udp PORT`               | One TCP or UDP port; repeatable                                |           |
| `--tcp-range LO HI`, `--udp-range LO HI` | A port range; repeatable                                       |           |
| `--src-ports LO HI`                      | Source ports of every TCP and UDP flag; given once             | any       |
| `--icmp TYPE`                            | ICMP type, any code; repeatable                                |           |
| `--icmp-code TYPE CODE`                  | ICMP type and code; repeatable                                 |           |
| `--protocol N`                           | Any other IP protocol by number, e.g. `47` for GRE; repeatable |           |
| `--requests FILE`                        | YAML file with a list of requests                              |           |
| `--name WORKSPACE`                       | Workspace to read                                              | `default` |
| `--no-implicit-deny`                     | Don't add the final deny-all rule                              | off       |
| `--format`                               | `table`, `json` or `yaml`                                      | `table`   |

A request comes either from the flags or from `--requests`, not both. With
flags, give at least one `--src`, one `--dst` and one service; the service flags
mix freely and together make one request. Names resolve as they would in a rule
of that firewall (its own objects first, then global ones).

`--tcp`, `--udp` and their range forms ask about every source port unless
`--src-ports` narrows them, so a rule limited to some source ports covers such a
request only in part. One port is written `--src-ports 53 53`. The flag needs at
least one TCP or UDP flag and leaves `--service`, ICMP and `--protocol` alone.
For different source ports per service, use `--requests` and write
`source_ports` on each [entry](../input-format.md#service-entries).

## Reading the table

Each request gets one row per option, best first.

**Granted**
: The rules that already give part of the request the wanted action.

**Missing**
: The rules that give the rest the other action. `implicit deny` means no rule
matches it; `undecided` (only with `--no-implicit-deny`) means nothing
decides it.

**Option**
: One way to grant the request. `insert after X, before Y` means a new rule
anywhere between rule X and rule Y has the same effect; `top` and `end` are
the start and end of the policy. `widen X` means adding the request's values
to rule X's sources, destinations and services, offered only when that adds
nothing beyond the request, and never for an empty rule or one with a negated list. `none needed` means it is already granted.

**Overrides**
: Explicit rules that would lose traffic to the change. Check these: an
override of a deny rule opens something someone closed on purpose.

**Left**
: Traffic of the request still not granted after the change. Empty means the
option grants all of it.

Options are ranked: full grant first, then fewest overrides, widen before
insert, then policy order.

## Examples

Load the sample estate first (`fireman load estate.yaml`):

:::{dropdown} `estate.yaml`

```{literalinclude} ../../examples/estate.yaml
:language: yaml
```

:::

Allow HTTPS from a range that `block-abusers` denies:

```sh
fireman place --firewall edge --policy inbound --action accept \
  --src 198.51.100.0/24 --dst web-servers --tcp 443
```

```text
                                                       Placement
┏━━━━━━━━━┳━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━┓
┃ Request ┃ Action ┃ Granted ┃ Missing                   ┃ Option                    ┃ Overrides                ┃ Left ┃
┡━━━━━━━━━╇━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━┩
│ #1      │ accept │         │ block-abusers (order_id   │ insert after top, before  │ block-abusers (order_id  │      │
│         │        │         │ 10)                       │ block-abusers (order_id   │ 10)                      │      │
│         │        │         │                           │ 10)                       │                          │      │
└─────────┴────────┴─────────┴───────────────────────────┴───────────────────────────┴──────────────────────────┴──────┘
```

The only way is a new rule above `block-abusers`, which then loses that traffic.
Requests given by flags have no name, so they show as `#1`.

The typed service flags build the services for you. Ping and a port range from
the LAN to the DMZ:

```sh
fireman place --firewall edge --policy inbound --action accept \
  --src lan --dst dmz --icmp 8 --tcp-range 8000 8080
```

```text
                                           Placement
┏━━━━━━━━━┳━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━┳━━━━━━┓
┃ Request ┃ Action ┃ Granted ┃ Missing       ┃ Option                       ┃ Overrides ┃ Left ┃
┡━━━━━━━━━╇━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━╇━━━━━━┩
│ #1      │ accept │         │ implicit deny │ insert after top, before end │           │      │
└─────────┴────────┴─────────┴───────────────┴──────────────────────────────┴───────────┴──────┘
```

No rule touches this traffic, so a new rule can go anywhere.

### Several requests from a file

`requests.yaml` holds four named requests against `edge/inbound`, each with
its own action. Its format is a list of mappings with `name` (optional),
`action` (optional, else `--action`), `sources`, `destinations` and `services`,
written like a [rule](../input-format.md#rules):

```{literalinclude} ../../examples/requests.yaml
:language: yaml
```

```sh
fireman place --firewall edge --policy inbound --requests requests.yaml
```

```text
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
│ monitoring-ping │ accept │                    │ implicit deny      │ insert after top,   │                    │      │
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

`block-scanners` has two options with the same cost. Widening `block-abusers`
(adding `192.0.2.0/24` to its sources) is listed first, since it adds no rule;
a new deny rule above `allow-web` works as well. `--format yaml` adds the
traffic of each decision.

## Common errors

Every input problem is collected and printed together, and the command exits 2.
A problem with flag input names the flag (`--src: ...`); one in a `--requests`
file gives the request's index from 0 and the field (`requests[1].sources: ...`).

| Message                                                                                | Cause                                                           |
| -------------------------------------------------------------------------------------- | --------------------------------------------------------------- |
| `firewall 'edge' has no policy 'inbund'`                                               | Typo in `--policy` (or `unknown firewall 'x'` for `--firewall`) |
| `--action: missing; give accept or deny`                                               | No `--action` with `--src`, `--dst` and a service               |
| `requests[0].action: missing; set it in the request or pass --action`                  | Neither the request nor `--action` gives one                    |
| `give --src, --dst and a service (--service or --tcp, --udp, ...), or --requests FILE` | Part of the request is missing                                  |
| `--requests cannot be combined with --src, --dst, --service or a typed service flag`   | Both input styles at once                                       |
| `--tcp 70000: port 70000 is outside 0-65535`                                           | A bad typed flag                                                |
| `request: matches no traffic`                                                          | A flag request that resolves to nothing, e.g. an empty group    |
| `requests[1]: matches no traffic`                                                      | Same, in a `--requests` file                                    |
| `--service: unknown service name 'http'`                                               | `--service` takes names only; use `--tcp 80` for a port         |
| `requests[3].action: Input should be 'accept' or 'deny'`                               | A bad entry in the `--requests` file (index from 0)             |
| `requests: no requests`                                                                | The `--requests` file is empty or `[]`                          |
