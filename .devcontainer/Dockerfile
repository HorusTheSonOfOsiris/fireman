FROM mcr.microsoft.com/devcontainers/python:3.3.4-3.15-trixie

RUN apt-get update \
    && apt-get install -y --no-install-recommends iptables ipset jq curl \
    && rm -rf /var/lib/apt/lists/*

COPY init-firewall.sh /usr/local/bin/init-firewall.sh

# Claude Code policy for this container: no attribution on commits or pull requests.
# Managed settings outrank every other settings file, and only root can change them.
# Make the directory first: COPY would create it as 0644 too, and nobody but root could look inside.
RUN install -d -m 0755 /etc/claude-code
COPY --chmod=0644 claude-managed-settings.json /etc/claude-code/managed-settings.json

# The base image gives vscode passwordless sudo for everything. Swap that for the
# firewall script alone, so the firewall can't be taken down from inside.
RUN chmod 0755 /usr/local/bin/init-firewall.sh \
    && rm -f /etc/sudoers.d/vscode \
    && echo "vscode ALL=(root) NOPASSWD: /usr/local/bin/init-firewall.sh" > /etc/sudoers.d/vscode-firewall \
    && chmod 0440 /etc/sudoers.d/vscode-firewall \
    && visudo -c
