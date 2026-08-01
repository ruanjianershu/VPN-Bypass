#!/bin/zsh
set -euo pipefail

repo_root=${0:A:h:h:h}

harness_bin="$repo_root/.build/openconnect-helper-harness"
swiftc -parse-as-library "$repo_root/Tests/Helper/OpenConnectProcessServiceHarness.swift" -o "$harness_bin"
"$harness_bin" >/dev/null
swift test --package-path "$repo_root" --filter 'OpenConnectLeaseRecoveryTests|OpenConnectSecurityRegressionTests' >/dev/null

print "openconnect-helper-harness: Swift ownership regression passed"
