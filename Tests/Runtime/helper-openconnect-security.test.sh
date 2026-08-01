#!/bin/zsh
set -euo pipefail

repo_root=${0:A:h:h:h}

if rg -n '/opt/homebrew/bin/openconnect|/usr/local/bin/openconnect' \
  "$repo_root/Helper" "$repo_root/Sources/VPNBypassCore"; then
  print -u2 "helper-managed OpenConnect must not execute Homebrew OpenConnect as root"
  exit 1
fi

if rg -n 'Process\(\)|/bin/(ba)?sh|-c,' \
  "$repo_root/Helper/OpenConnectProcessService.swift"; then
  print -u2 "OpenConnectProcessService must use fixed posix_spawn, not shell/Process execution"
  exit 1
fi

if rg -n 'no-cert-check|--password=|--passwd=' \
  "$repo_root/Helper/OpenConnectProcessService.swift" \
  "$repo_root/Sources/VPNBypassCore/OpenConnectCommandPolicy.swift"; then
  print -u2 "OpenConnect credentials or certificate bypass flags must not appear in argv"
  exit 1
fi

rg -n 'POSIX_SPAWN_SETPGROUP' "$repo_root/Helper/OpenConnectProcessService.swift" >/dev/null

print "helper-openconnect-security: source policy checks passed"
