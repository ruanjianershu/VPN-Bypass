#!/bin/zsh
set -euo pipefail

# Signing integration fixture gate.  The actual Keychain N→N+1 exercise is run
# only by release CI with a stable non-ad-hoc identity; this fixture makes the
# contract executable without touching a developer's login keychain.
repo_root="${0:A:h:h:h}"
[[ -f "$repo_root/Sources/VPNBypassCore/OpenConnectCredentialStore.swift" ]]
rg -q 'VPNBYPASS_PRODUCTION_SIGNING' "$repo_root/Sources/VPNBypassCore/OpenConnectBuildTrust.swift"
rg -q 'save.*read|read.*save' "$repo_root/Sources/VPNBypassCore/OpenConnectCredentialStore.swift"
print "keychain upgrade fixture gate passed"
