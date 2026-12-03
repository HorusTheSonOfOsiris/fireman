---
description: >-
  Check whether traffic is already allowed or blocked by a firewall policy, and which rules decide it, with fireman covered. Works in scripts.
---

# fireman covered: is this traffic already allowed?

`covered` answers "is this already allowed?" (or blocked). For each request it
tells you whether the policy gives all of that traffic the action you want, and
which rules decide each part. The exit code carries the answer, so it works as
a check in scripts. It takes exactly the same inputs as {doc}`fireman place <place>`, and
compiles only the chosen policy.

## Synopsis

```text
fireman covered --firewall FW --policy P [--action accept|deny]
                (--src V... --dst V... SERVICE... | --requests FILE)
                [--name WORKSPACE] [--no-implicit-deny] [--format table|json|yaml]
```

The options are those of `place`; see [its table](place.md#synopsis). In
short: `--firewall` and `--policy` are required, the request comes from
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

Traffic no rule decides (possible with `--no-implicit-deny`) is not covered.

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

In `missing`, a rule with `order_id` and `name` both `null` is the implicit
deny, and a `rule` that is itself `null` is undecided traffic.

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
│ #1      │ accept │ no      │            │ implicit deny                                                 │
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
│ monitoring-ping │ accept │ no      │                                        │ implicit deny                          │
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

## Common errors

The same as for [`place`](place.md#common-errors), all with exit 2, including a request that
matches no traffic (an empty group never counts as covered). One more you may
meet with a requests file:

```text
Error: requests[1].sources: unknown address name or invalid address 'lab'
```

`lab` in the second request (`admin-ssh`, index from 0) is neither a name in
the workspace nor an address.
