#!/usr/bin/env bash
# Egress allowlist for the dev container: outbound traffic is dropped unless it goes to
# one of the hosts below, on HTTPS. Runs as root from postStartCommand; it is the only
# command the container user may run with sudo.
#
# It takes no arguments and reads nothing from the workspace, on purpose: to change the
# list, edit this file and rebuild the container.
set -euo pipefail
IFS=$'\n\t'

ALLOWED_DOMAINS=(
  # Claude Code
  api.anthropic.com
  claude.ai
  platform.claude.com
  console.anthropic.com
  mcp-proxy.anthropic.com
  downloads.claude.ai
  # Python and Node packages
  pypi.org
  files.pythonhosted.org
  registry.npmjs.org
  # GitHub downloads that sit outside the ranges published at api.github.com/meta
  # (uv's Python builds, prek hooks)
  release-assets.githubusercontent.com
  objects.githubusercontent.com
  raw.githubusercontent.com
  codeload.github.com
  # Sphinx intersphinx inventories
  docs.python.org
  docs.pydantic.dev
  docs.sqlalchemy.org
  # JetBrains backend: plugins, licence, AI
  plugins.jetbrains.com
  download.jetbrains.com
  download-cdn.jetbrains.com
  resources.jetbrains.com
  cache-redirector.jetbrains.com
  account.jetbrains.com
  www.jetbrains.com
  api.jetbrains.ai
)

SET=allowed-egress

# Collect the addresses while the network is still open.
ipset create "$SET" hash:net -exist
ipset flush "$SET"

if meta=$(curl -fsS --max-time 15 https://api.github.com/meta); then
  # IPv4 only: IPv6 is dropped wholesale below.
  while read -r cidr; do
    ipset add "$SET" "$cidr" -exist
  done < <(jq -r '(.web + .api + .git)[] | select(contains(":") | not)' <<<"$meta")
else
  echo "warning: could not fetch GitHub's address ranges, falling back to DNS" >&2
  ALLOWED_DOMAINS+=(github.com api.github.com)
fi

for domain in "${ALLOWED_DOMAINS[@]}"; do
  ips=$(getent ahostsv4 "$domain" | awk '{print $1}' | sort -u || true)
  if [[ -z "$ips" ]]; then
    echo "warning: $domain did not resolve, skipping" >&2
    continue
  fi
  while read -r ip; do
    ipset add "$SET" "$ip" -exist
  done <<<"$ips"
done

# Only the filter table is touched: Docker keeps its own rules in nat.
# Inbound stays open, since that is how the IDE reaches the container.
iptables -P OUTPUT ACCEPT
iptables -F OUTPUT

iptables -A OUTPUT -o lo -j ACCEPT
iptables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT

# DNS, to the configured resolvers only.
while read -r resolver; do
  iptables -A OUTPUT -p udp -d "$resolver" --dport 53 -j ACCEPT
  iptables -A OUTPUT -p tcp -d "$resolver" --dport 53 -j ACCEPT
done < <(awk '$1 == "nameserver" && $2 !~ /:/ {print $2}' /etc/resolv.conf)

iptables -A OUTPUT -p tcp --dport 443 -m set --match-set "$SET" dst -j ACCEPT

# Reject rather than drop, so blocked calls fail at once instead of hanging.
iptables -A OUTPUT -j REJECT --reject-with icmp-admin-prohibited
iptables -P OUTPUT DROP

if command -v ip6tables >/dev/null; then
  ip6tables -P OUTPUT ACCEPT
  ip6tables -F OUTPUT
  ip6tables -A OUTPUT -o lo -j ACCEPT
  ip6tables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
  ip6tables -P OUTPUT DROP
fi

# Prove it works both ways.
if curl -s --max-time 5 -o /dev/null https://example.com; then
  echo "error: firewall is up but example.com is still reachable" >&2
  exit 1
fi
if ! curl -fsS --max-time 10 -o /dev/null https://api.github.com/zen; then
  echo "error: firewall is up but api.github.com is not reachable" >&2
  exit 1
fi
echo "firewall: egress limited to $(ipset list "$SET" | grep -c '^[0-9]') allowed networks"
