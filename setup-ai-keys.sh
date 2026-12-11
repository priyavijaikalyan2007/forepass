#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
# SPDX-FileCopyrightText: 2026 Outcrop Inc
# SPDX-License-Identifier: GPL-3.0-or-later
# Repository: forepass
# File GUID: 77b1bab7-5c5d-4f72-bcae-7c4a05bacb31
# Created: 2026

# AGENT: Research step 7. Writes the model providers' API keys into the lab
# VM, at /etc/forepass-lab/keys.env, mode 600, owned by root. The file lives
# inside the VM, never on the host. Asks for each key without showing it, so
# no key reaches the screen, the shell history, or the process list.
#
# Run it as yourself, not with sudo. Lima keeps each user's VMs under that
# user's home, so limactl run as root cannot find the lab VM. The write
# inside the VM uses the VM's own sudo, which needs no password.
#
# Usage: ./setup-ai-keys.sh [vm-name]

set -euo pipefail

vm=${1:-forepass-lab}
target=/etc/forepass-lab/keys.env

if [ "$(id -u)" -eq 0 ]; then
  echo "Run this as yourself, not with sudo. limactl as root cannot find the lab VM." >&2
  exit 1
fi
if ! command -v limactl >/dev/null; then
  echo "limactl is not on your PATH." >&2
  exit 1
fi
if [ "$(limactl list --format '{{.Status}}' "$vm" 2>/dev/null)" != "Running" ]; then
  echo "The VM $vm is not running. Start it with: limactl start $vm" >&2
  exit 1
fi

# Reads one key from the terminal without echo. The key goes into the
# variable that the caller names.
ask() {
  local prompt=$1 name=$2 value
  IFS= read -rs -p "$prompt" value < /dev/tty
  echo
  printf -v "$name" '%s' "$value"
}

ask 'Moonshot (Kimi) API key: ' moonshot
ask 'Z.ai (GLM) API key: ' zai
ask 'DeepSeek API key (press Enter to skip): ' deepseek

if [ -z "$moonshot" ] || [ -z "$zai" ]; then
  unset moonshot zai deepseek
  echo "The Moonshot and Z.ai keys are both required. Nothing was written." >&2
  exit 1
fi

# printf is a bash builtin, so no key appears in the process list.
{
  printf 'MOONSHOT_API_KEY=%s\n' "$moonshot"
  printf 'ZAI_API_KEY=%s\n' "$zai"
  if [ -n "$deepseek" ]; then
    printf 'DEEPSEEK_API_KEY=%s\n' "$deepseek"
  fi
} | limactl shell "$vm" -- sudo sh -c "umask 077; mkdir -p /etc/forepass-lab; cat > $target"
unset moonshot zai deepseek

# Shows the file's mode and owner, and each variable's name, never a value.
limactl shell "$vm" -- sudo sh -c "stat -c '%a %U:%G' $target; cut -d= -f1 $target"
echo "The keys are in $target inside $vm."
