#!/usr/bin/env bash
set -euo pipefail

# Container-level SSRF egress firewall for arix-browser-sidecar.
# Runs as root ONLY at container boot to install kernel iptables/ip6tables OUTPUT DROP
# rules blocking RFC1918, cloud metadata (169.254.169.254), CGNAT, multicast, reserved,
# IPv6 ULA/link-local/tunneling/IPv4-mapped ranges, AND pwuser loopback access to the
# sidecar's own HTTP port, then immediately drops ALL privileges to `pwuser`.

STRICT="${ARIX_EGRESS_FIREWALL_STRICT:-1}"
SIDECAR_PORT="${PORT:-3001}"
PWUSER_UID="$(id -u pwuser 2>/dev/null || echo 1000)"

select_iptables() {
  local base="$1"
  if command -v "${base}-nft" >/dev/null 2>&1 && "${base}-nft" -L OUTPUT -n >/dev/null 2>&1; then
    echo "${base}-nft"
    return 0
  fi
  if command -v "${base}-legacy" >/dev/null 2>&1 && "${base}-legacy" -L OUTPUT -n >/dev/null 2>&1; then
    echo "${base}-legacy"
    return 0
  fi
  if command -v "${base}" >/dev/null 2>&1 && "${base}" -L OUTPUT -n >/dev/null 2>&1; then
    echo "${base}"
    return 0
  fi
  return 1
}

apply_ipv4_rules() {
  local ipt="$1"
  # 1. Allow replies to already-established inbound API calls from arix-v4 on arix-internal
  "$ipt" -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  # 2. Allow Docker embedded DNS resolver (127.0.0.11:53)
  "$ipt" -A OUTPUT -d 127.0.0.11/32 -p udp --dport 53 -j ACCEPT
  "$ipt" -A OUTPUT -d 127.0.0.11/32 -p tcp --dport 53 -j ACCEPT
  # 3. Block unprivileged pwuser (Chromium) from initiating NEW loopback connections to the sidecar API/metrics port
  "$ipt" -A OUTPUT -o lo -m owner --uid-owner "$PWUSER_UID" -p tcp --dport "$SIDECAR_PORT" -m conntrack --ctstate NEW -j DROP
  # 4. Allow remaining loopback traffic (Chromium internal DevTools IPC & root container HEALTHCHECK)
  "$ipt" -A OUTPUT -o lo -j ACCEPT

  # 5. Block all private, link-local, cloud metadata (IMDS), CGNAT, unspecified, multicast, and reserved IPv4
  for cidr in \
    10.0.0.0/8 \
    172.16.0.0/12 \
    192.168.0.0/16 \
    169.254.0.0/16 \
    100.64.0.0/10 \
    127.0.0.0/8 \
    0.0.0.0/8 \
    224.0.0.0/4 \
    240.0.0.0/4; do
    "$ipt" -A OUTPUT -d "$cidr" -j DROP
  done
}

apply_ipv6_rules() {
  local ip6t="$1"
  "$ip6t" -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  "$ip6t" -A OUTPUT -o lo -m owner --uid-owner "$PWUSER_UID" -p tcp --dport "$SIDECAR_PORT" -m conntrack --ctstate NEW -j DROP
  "$ip6t" -A OUTPUT -o lo -j ACCEPT

  for cidr in \
    ::/128 \
    ::1/128 \
    ::/96 \
    fc00::/7 \
    fe80::/10 \
    fec0::/10 \
    ff00::/8 \
    64:ff9b::/96 \
    64:ff9b:1::/48 \
    2002::/16 \
    2001::/32 \
    ::ffff:10.0.0.0/104 \
    ::ffff:172.16.0.0/108 \
    ::ffff:192.168.0.0/112 \
    ::ffff:169.254.0.0/112 \
    ::ffff:100.64.0.0/106 \
    ::ffff:127.0.0.0/104 \
    ::ffff:0.0.0.0/104 \
    ::ffff:224.0.0.0/100 \
    ::ffff:240.0.0.0/100; do
    "$ip6t" -A OUTPUT -d "$cidr" -j DROP
  done
}

if [ "$(id -u)" = "0" ]; then
  IPT4="$(select_iptables iptables || true)"
  if [ -n "$IPT4" ]; then
    if ! apply_ipv4_rules "$IPT4"; then
      if [ "$STRICT" = "1" ]; then
        echo "[arix-browser-sidecar] FATAL: failed to apply IPv4 egress firewall rules via $IPT4 (ARIX_EGRESS_FIREWALL_STRICT=1)" >&2
        exit 1
      fi
      echo "[arix-browser-sidecar] WARN: IPv4 iptables egress rules could not be applied" >&2
    fi
  elif [ "$STRICT" = "1" ]; then
    echo "[arix-browser-sidecar] FATAL: no working iptables backend found (ARIX_EGRESS_FIREWALL_STRICT=1)" >&2
    exit 1
  fi

  IPV6_DISABLED="$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null || echo 1)"
  if [ "$IPV6_DISABLED" = "0" ]; then
    IPT6="$(select_iptables ip6tables || true)"
    if [ -n "$IPT6" ]; then
      if ! apply_ipv6_rules "$IPT6"; then
        if [ "$STRICT" = "1" ]; then
          echo "[arix-browser-sidecar] FATAL: failed to apply IPv6 egress firewall rules via $IPT6 (ARIX_EGRESS_FIREWALL_STRICT=1)" >&2
          exit 1
        fi
        echo "[arix-browser-sidecar] WARN: IPv6 ip6tables egress rules could not be applied" >&2
      fi
    elif [ "$STRICT" = "1" ]; then
      echo "[arix-browser-sidecar] FATAL: IPv6 is enabled but no working ip6tables backend found (ARIX_EGRESS_FIREWALL_STRICT=1)" >&2
      exit 1
    fi
  fi

  # Drop all privileges permanently to unprivileged pwuser before launching Node/Chromium
  exec gosu pwuser "$@"
else
  exec "$@"
fi
