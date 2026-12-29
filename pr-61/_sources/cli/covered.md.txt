---
description: >-
  Check whether traffic is already allowed or blocked by a firewall policy, and which rules decide it, with fireman covered. Works in scripts.
---

# fireman covered: is this traffic already allowed?

`covered` answers "is this already allowed?" (or blocked). For each request it
tells you whether the policy gives all of that traffic the action you want, and
which rules decide each part. The exit code carries the answer, so it works as
a check in scripts. It takes the same inputs as {doc}`fireman place <place>`, and
compiles only the chosen policy. With `--path` it follows a request
[through several policies](#along-a-path) instead of one.

## Synopsis

```text
fireman covered (--firewall FW --policy P | --path FW::P...) [--action accept|deny]
                (--src V... --dst V... SERVICE... | --requests FILE)
                [--name WORKSPACE] [--format table|json|yaml]
```

The options are those of `place`, plus `--path`; see [its table](place.md#synopsis). In
short: give `--firewall` and `--policy`, or one `--path` per hop. The request comes from
`--src`/`--dst` plus services (`--service`, `--tcp`, `--udp`, `--tcp-range`,
`--udp-range`, `--icmp`, `--icmp-code`, `--protocol`, narrowed by `--src-ports`)
or from `--requests FILE`, and `--action` applies to requests without their own.

Exit codes:

| Code | Meaning                        |
| ---- | ------------------------------ |
| 0    | Every request is covered       |
| 1    | At least one request is not    |
| 2    | Bad input; nothing was checked |

An empty requests file, or one holding `[]`, is bad input (exit 2), so a CI
gate never passes on zero requests.

Traffic no rule decides (the policy's `default_action` is `unknown`) is not covered.
On a path, another hop can still deny it.

## Examples

Load the sample estate first (`fireman load estate.yaml`):

:::{dropdown} `estate.yaml`

```{literalinclude} ../../examples/estate.yaml
:language: yaml
```

:::

Is HTTPS from the partner network to the web servers allowed?

```sh
fireman covered --firewall edge --policy inbound --action accept \
  --src 203.0.113.0/24 --dst web-servers --tcp 443
echo $?
```

```text
                                       Coverage
┏━━━━━━━━━┳━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━┓
┃ Request ┃ Action ┃ Covered ┃ Decided by                                  ┃ Missing ┃
┡━━━━━━━━━╇━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━┩
│ #1      │ accept │ yes     │ allow-web (order_id 20)                     │         │
│         │        │         │ 203.0.113.0/24 > 192.168.10.10/31 : tcp 443 │         │
└─────────┴────────┴─────────┴─────────────────────────────────────────────┴─────────┘
0
```

**Decided by** lists each rule that gives part of the request the wanted
action, with that part as `sources > destinations : services`. **Missing**
does the same for the parts that get the other action, or none. Here
`web-servers` is `edge`'s own two servers, `192.168.10.10/31`.

The same check as JSON, for scripts:

```sh
fireman covered --firewall edge --policy inbound --action accept \
  --src 203.0.113.0/24 --dst web-servers --tcp 443 --format json
```

<!-- prettier-ignore -->
```json
[
  {
    "name": null,
    "coverage": {
      "action": "accept",
      "covered": true,
      "granted": [
        {
          "rule": {
            "order_id": 20,
            "name": "allow-web"
          },
          "traffic": [
            {
              "sources": [
                "203.0.113.0/24"
              ],
              "destinations": [
                "192.168.10.10/31"
              ],
              "services": [
                "tcp 443"
              ]
            }
          ]
        }
      ],
      "missing": []
    }
  }
]
```

In `missing`, a rule with `order_id` and `name` both `null` is the default
action, and a `rule` that is itself `null` is undecided traffic.

Ask about high source ports only; traffic shows the limit as `sport`:

```sh
fireman covered --firewall edge --policy inbound --action accept \
  --src 203.0.113.0/24 --dst web-servers --tcp 8443 --src-ports 1024 65535
echo $?
```

```text
                                                 Coverage
┏━━━━━━━━━┳━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Request ┃ Action ┃ Covered ┃ Decided by ┃ Missing                                                       ┃
┡━━━━━━━━━╇━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ #1      │ accept │ no      │            │ default action                                                │
│         │        │         │            │ 203.0.113.0/24 > 192.168.10.10/31 : tcp 8443 sport 1024-65535 │
└─────────┴────────┴─────────┴────────────┴───────────────────────────────────────────────────────────────┘
1
```

Every request in `requests.yaml`:

:::{dropdown} `requests.yaml`

```{literalinclude} ../../examples/requests.yaml
:language: yaml
```

:::

```sh
fireman covered --firewall edge --policy inbound --requests requests.yaml
echo $?
```

```text
                                                        Coverage
┏━━━━━━━━━━━━━━━━━┳━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Request         ┃ Action ┃ Covered ┃ Decided by                             ┃ Missing                                ┃
┡━━━━━━━━━━━━━━━━━╇━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ partner-https   │ accept │ yes     │ allow-web (order_id 20)                │                                        │
│                 │        │         │ 203.0.113.0/24 > 192.168.10.10/31 :    │                                        │
│                 │        │         │ tcp 443                                │                                        │
├─────────────────┼────────┼─────────┼────────────────────────────────────────┼────────────────────────────────────────┤
│ admin-ssh       │ accept │ yes     │ allow-admin-ssh (order_id 60)          │                                        │
│                 │        │         │ 10.1.0.0/16 > 192.168.10.0/29,         │                                        │
│                 │        │         │ 192.168.10.8/31, 192.168.10.13/32,     │                                        │
│                 │        │         │ 192.168.10.14/31, 192.168.10.16/28,    │                                        │
│                 │        │         │ 192.168.10.32/27, 192.168.10.64/26,    │                                        │
│                 │        │         │ 192.168.10.128/25 : tcp 22             │                                        │
├─────────────────┼────────┼─────────┼────────────────────────────────────────┼────────────────────────────────────────┤
│ monitoring-ping │ accept │ no      │                                        │ default action                         │
│                 │        │         │                                        │ 10.1.20.0/24 > 192.168.10.0/24 : icmp  │
│                 │        │         │                                        │ type 8                                 │
├─────────────────┼────────┼─────────┼────────────────────────────────────────┼────────────────────────────────────────┤
│ block-scanners  │ deny   │ no      │                                        │ allow-web (order_id 20)                │
│                 │        │         │                                        │ 192.0.2.0/24 > 192.168.10.10/31 : tcp  │
│                 │        │         │                                        │ 80, tcp 443                            │
└─────────────────┴────────┴─────────┴────────────────────────────────────────┴────────────────────────────────────────┘
1
```

Two requests are not covered, so the exit code is 1. `admin-ssh` shows how
`dmz-hosts` resolves: the DMZ minus the three global web servers, as prefixes.
Run {doc}`fireman place <place>` with the same file to see how to fix the other two.

## Along a path

Traffic often crosses more than one firewall. Give one `--path FIREWALL::POLICY`
per hop to ask about all of them at once. The order of the hops changes the order
of the rows, not the answer. What counts as covered depends on the action:

**Accept**
: Covered when every hop accepts all of the traffic.

**Deny**
: Covered when every part of the traffic is denied by at least one hop.

The example adds a second firewall, `core`, between the LAN and `edge`. Load
both files with `fireman load estate.yaml core.yaml`:

:::{dropdown} `core.yaml`

```{literalinclude} ../../examples/core.yaml
:language: yaml
```

:::

Can the LAN reach the partner's web server through both?

```sh
fireman covered --path core::from-lan --path edge::outbound --action accept \
  --src lan --dst partner-api --service web
echo $?
```

```text
                                                     Path coverage
┏━━━━━━━━━┳━━━━━━━━┳━━━━━━━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Request ┃ Action ┃ Hop            ┃ Covered ┃ Decided by                         ┃ Missing                           ┃
┡━━━━━━━━━╇━━━━━━━━╇━━━━━━━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ #1      │ accept │ core::from-lan │ no      │ allow-https (order_id 20)          │ default action                    │
│         │        │                │         │ 10.1.0.0/16 > 203.0.113.50/32 :    │ 10.1.0.0/16 > 203.0.113.50/32 :   │
│         │        │                │         │ tcp 443                            │ tcp 80                            │
├─────────┼────────┼────────────────┼─────────┼────────────────────────────────────┼───────────────────────────────────┤
│         │        │ edge::outbound │ yes     │ allow-web-out (order_id 30)        │                                   │
│         │        │                │         │ 10.1.0.0/16 > 203.0.113.50/32 :    │                                   │
│         │        │                │         │ tcp 80, tcp 443                    │                                   │
├─────────┼────────┼────────────────┼─────────┼────────────────────────────────────┼───────────────────────────────────┤
│         │        │ end to end     │ no      │                                    │ 10.1.0.0/16 > 203.0.113.50/32 :   │
│         │        │                │         │                                    │ tcp 80                            │
└─────────┴────────┴────────────────┴─────────┴────────────────────────────────────┴───────────────────────────────────┘
1
```

Each hop has a row with its own answer, and the last row, `end to end`, answers
for the whole path. Its **Missing** is the traffic that doesn't get the action,
and the exit code follows it. Here `edge` allows HTTP and HTTPS, but `core`
only HTTPS, so HTTP doesn't get through.

Every hop is checked against the whole request, even when an earlier one blocks
it, so one run shows what blocks it at each hop.

With `--action deny`, the hops can block a request between them:

```sh
fireman covered --path core::from-lan --path edge::outbound --action deny \
  --src lan --dst partner-api --tcp 22 --tcp 80
echo $?
```

```text
                                                     Path coverage
┏━━━━━━━━━┳━━━━━━━━┳━━━━━━━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Request ┃ Action ┃ Hop            ┃ Covered ┃ Decided by                         ┃ Missing                           ┃
┡━━━━━━━━━╇━━━━━━━━╇━━━━━━━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ #1      │ deny   │ core::from-lan │ no      │ default action                     │ allow-ssh (order_id 30)           │
│         │        │                │         │ 10.1.0.0/16 > 203.0.113.50/32 :    │ 10.1.0.0/16 > 203.0.113.50/32 :   │
│         │        │                │         │ tcp 80                             │ tcp 22                            │
├─────────┼────────┼────────────────┼─────────┼────────────────────────────────────┼───────────────────────────────────┤
│         │        │ edge::outbound │ no      │ default action                     │ allow-web-out (order_id 30)       │
│         │        │                │         │ 10.1.0.0/16 > 203.0.113.50/32 :    │ 10.1.0.0/16 > 203.0.113.50/32 :   │
│         │        │                │         │ tcp 22                             │ tcp 80                            │
├─────────┼────────┼────────────────┼─────────┼────────────────────────────────────┼───────────────────────────────────┤
│         │        │ end to end     │ yes     │                                    │                                   │
└─────────┴────────┴────────────────┴─────────┴────────────────────────────────────┴───────────────────────────────────┘
0
```

Neither firewall denies all of it, but `core` stops HTTP and `edge` stops SSH,
so nothing gets through.

In JSON and YAML, `coverage` holds the end-to-end `action` and `covered`, the
`hops` (each with its `firewall`, `policy` and own `coverage`) and `left`, the
traffic that doesn't get the action end to end.

Good to know:

- Every hop is checked with the same addresses. If a firewall translates them
  (NAT), run one check per side, with the addresses seen there, and put that
  firewall on the side whose addresses its rules use. To accept, both sides must
  be covered; to deny, one is enough, but two uncovered sides don't prove that
  anything gets through.
- Only the direction you ask about is checked. Stateful firewalls let replies
  through on their own; for connections opened from the other side, ask again
  with the hops, source and destination that apply there.
- Fireman doesn't know your network layout, so you choose the hops.

## Common errors

The same as for [`place`](place.md#common-errors), all with exit 2, including a request that
matches no traffic (an empty group never counts as covered). One more you may
meet with a requests file:

```text
Error: requests[1].sources: unknown address name or invalid address 'lab'
```

`lab` in the second request (`admin-ssh`, index from 0) is neither a name in
the workspace nor an address.

With `--path`, a name must mean the same on every hop, since a firewall's own
objects override global ones:

```text
Error: --dst: 'web-servers' on 'core' is not the same as on 'edge'
```

`edge` has its own `web-servers`, with one address fewer than the global one
`core` sees. Write the addresses out instead.

```text
Error: --path 'core:from-lan': no such policy; write FIREWALL::POLICY, see `fireman list policies`
```

The separator is two colons. Quote a value whose names hold spaces, as in
`--path "dc 1::from lan"`.
