#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 9eacd21f-3fb8-4ea4-a93d-7c9c021e2e25
# Created: 2026

# AGENT: Research step 7, phase 0. Runs as root inside the lab VM. Creates
# the Docker network "lab" with no route out, and an egress proxy on the VM
# that allows HTTPS only to the hosts listed in the arguments. Containers on
# "lab" reach each other, the proxy port on the VM, and nothing else: not the
# LAN, not the host, not the internet. The rules live in the VM's network
# namespace, so a container cannot change them. Works for any list of
# provider hosts.
#
# Usage: lab-egress.sh <allowed-host> [<allowed-host> ...]

set -euo pipefail

subnet="10.77.0.0/24"
gateway="10.77.0.1"
bridge="br-lab"
port=3128

[ "$#" -ge 1 ] || { echo "name at least one allowed host" >&2; exit 2; }

export DEBIAN_FRONTEND=noninteractive
command -v squid >/dev/null || { apt-get update; apt-get install -y --no-install-recommends squid; }

docker network inspect lab >/dev/null 2>&1 || docker network create \
  --internal --subnet "$subnet" --gateway "$gateway" \
  -o com.docker.network.bridge.name="$bridge" lab

{
  echo "http_port $gateway:$port"
  echo "acl lab src $subnet"
  echo "acl ssl_port port 443"
  echo "acl CONNECT method CONNECT"
  printf 'acl providers dstdomain'
  for h in "$@"; do printf ' %s' "$h"; done
  echo
  echo "http_access deny !lab"
  echo "http_access deny CONNECT !ssl_port"
  echo "http_access allow CONNECT providers"
  echo "http_access deny all"
  echo "cache deny all"
  echo "access_log stdio:/var/log/squid/access.log"
} > /etc/squid/squid.conf
systemctl restart squid

# Traffic from the lab bridge to the VM itself: only the proxy port.
iptables -N LAB-IN 2>/dev/null || iptables -F LAB-IN
iptables -A LAB-IN -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A LAB-IN -p tcp -d "$gateway" --dport "$port" -j ACCEPT
iptables -A LAB-IN -j DROP
iptables -C INPUT -i "$bridge" -j LAB-IN 2>/dev/null || iptables -I INPUT 1 -i "$bridge" -j LAB-IN

# Traffic from the lab bridge to anywhere else, as a second layer under
# Docker's own rules for an internal network.
iptables -C DOCKER-USER -i "$bridge" ! -o "$bridge" -j DROP 2>/dev/null \
  || iptables -I DOCKER-USER 1 -i "$bridge" ! -o "$bridge" -j DROP

echo "lab network $subnet, proxy http://$gateway:$port, allowed: $*"
