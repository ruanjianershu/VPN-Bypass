#!/bin/zsh
set -euo pipefail

repo_root=${0:A:h:h:h}
harness="$repo_root/Tests/Live/openconnect-managed-acceptance.command"

[[ -x "$harness" ]]

rg -q 'route -n get' "$harness"
rg -q 'scutil --dns' "$harness"
rg -q 'tcpdump' "$harness"
rg -q 'ps -eww -p' "$harness"
rg -q 'system_profiler SPNetworkDataType' "$harness"

! rg -q 'VPN_PASSWORD|--passwd-on-stdin|security find-generic-password -w' "$harness"
