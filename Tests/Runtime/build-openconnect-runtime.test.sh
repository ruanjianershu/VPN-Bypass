#!/bin/zsh
set -euo pipefail

repo_root="${0:A:h:h:h}"
build_script="$repo_root/scripts/build-openconnect-runtime-native.sh"
verify_script="$repo_root/scripts/verify-openconnect-runtime.sh"
merge_script="$repo_root/scripts/merge-openconnect-runtime.sh"
lockfile="$repo_root/OpenConnectRuntime/runtime-lock.json"

[[ -x "$build_script" ]] || { print -u2 "missing native builder"; exit 1; }
[[ -x "$verify_script" ]] || { print -u2 "missing verifier"; exit 1; }
[[ -x "$merge_script" ]] || { print -u2 "missing merger"; exit 1; }
[[ -f "$lockfile" ]] || { print -u2 "missing runtime lock"; exit 1; }

rg -q 'MACOSX_DEPLOYMENT_TARGET=13\.0' "$build_script"
rg -q 'OPENCONNECT_BUILD_TOOL_PATH' "$build_script"
rg -q 'PKG_CONFIG_LIBDIR=' "$build_script"
rg -q -- '--without-trust-paths' "$build_script"
rg -q -- '--without-python' "$build_script"
rg -q 'gettext-runtime' "$build_script"
rg -q --fixed-strings -- '--with-vpnc-script=/Library/PrivilegedHelperTools/com.geiserx.vpnbypass.openconnect-runtime/libexec/vpnc-script' "$build_script"
rg -q --fixed-strings -- 'download_locked vpncScript "$LOCK_VNCSCRIPT_URL" "$LOCK_VNCSCRIPT_SHA"' "$build_script"
rg -q --fixed-strings -- 'cp "$prefix/sbin/openconnect" "$stage/bin/openconnect"' "$build_script"
rg -q --fixed-strings -- 'source="$prefix/lib/$dylib"' "$build_script"
rg -q --fixed-strings -- '[[ -e "$source" ]] || source="$(/usr/bin/find "$prefix/lib" -type f -name "$dylib" -print -quit)"' "$build_script"
if rg -q --fixed-strings -- '$prefix/bin/openconnect' "$build_script"; then
    print -u2 "OpenConnect installs into prefix/sbin, not prefix/bin"
    exit 1
fi
rg -q 'install_name_tool' "$build_script"
rg -q 'install_name_tool.*-change' "$build_script"
rg -q 'install_name_tool.*-delete_rpath' "$build_script"
rg -q --fixed-strings -- 'delete_all_rpaths "$macho"' "$build_script"
rg -q 'otool -L' "$build_script"
rg -q '@rpath' "$build_script"
rg -q 'VPNPID' "$repo_root/Sources/VPNBypassVpncAdapter/AdapterMain.swift"
rg -q 'otool -L' "$verify_script"
rg -q 'vtool -show-build' "$verify_script"
rg -q 'lipo -create' "$merge_script"
rg -q --fixed-strings -- 'delete_all_rpaths "$tmp/libexec/vpn-bypass-vpnc-adapter"' "$merge_script" || {
    print -u2 "merge script must strip adapter rpaths before signing"
    exit 1
}
if rg -n 'read -r path\b' "$merge_script" "$verify_script"; then
    print -u2 "runtime scripts must not assign to zsh's special path variable"
    exit 1
fi
rg -q 'line\[:1\]\.isspace()' "$merge_script" || {
    print -u2 "merge manifest parser must ignore non-dependency otool title lines"
    exit 1
}
rg -q 'line\[:1\]\.isspace()' "$verify_script" || {
    print -u2 "verifier manifest parser must ignore non-dependency otool title lines"
    exit 1
}
rg -q 'awk.*\[\[:space:\]\]' "$verify_script" || {
    print -u2 "verifier shell parser must ignore non-dependency otool title lines"
    exit 1
}

python3 - "$lockfile" <<'PY'
import json, re, sys
lock = json.load(open(sys.argv[1]))
assert lock["formatVersion"] == 1
assert lock["deploymentTarget"] == "13.0"
items = [lock["openConnect"], lock["vpncScript"], *lock["dependencies"]]
order = {item["name"]: index for index, item in enumerate(lock["dependencies"])}
for before, after in (("gmp", "nettle"), ("nettle", "gnutls"),
                      ("libffi", "p11-kit"),
                      ("libtasn1", "p11-kit"), ("libtasn1", "gnutls"),
                      ("libxml2", "stoken"), ("libunistring", "gnutls"),
                      ("p11-kit", "gnutls")):
    assert order[before] < order[after], (before, after)
for item in items:
    if item.get("name") == "nettle":
        assert item["version"].startswith("3."), item["version"]
        assert item["expectedDylibs"] == ["libnettle.8.dylib", "libhogweed.6.dylib"], item["expectedDylibs"]
    if item.get("name") == "libtasn1" and item["version"] == "4.21.0":
        assert item["url"].endswith(".tar.gz"), item["url"]
    if item.get("name") == "stoken":
        assert "archive/refs/tags" not in item["url"], item["url"]
        assert "sourceforge.net/projects/stoken/files/" in item["url"], item["url"]
    if item.get("name") == "gettext":
        assert item["expectedDylibs"] == ["libintl.8.dylib"], item["expectedDylibs"]
    if item.get("name") == "libxml2":
        assert item["expectedDylibs"] == ["libxml2.16.dylib"], item["expectedDylibs"]
    for key in ("version", "url", "sha256", "license"):
        # vpncScript calls its source identifier a revision rather than version.
        if key == "version" and "version" not in item:
            assert item.get("revision")
        else:
            assert item.get(key), (item, key)
    assert re.fullmatch(r"[0-9a-f]{64}", item["sha256"])
    assert item.get("expectedDylibs") is not None
PY

if rg -q '/opt/homebrew/bin/openconnect|/usr/local/bin/openconnect' \
  "$repo_root/Helper/OpenConnectProcessService.swift" 2>/dev/null; then
    print -u2 "helper must not execute Homebrew"
    exit 1
fi

requested_arch="arm64"
[[ "$(uname -m)" == "$requested_arch" ]] && requested_arch="x86_64"
if "$build_script" --arch "$requested_arch" --lock "$lockfile" --output "$(mktemp -d)" >/dev/null 2>&1; then
    print -u2 "builder accepted a non-native architecture"
    exit 1
fi

print "build-openconnect-runtime: policy checks passed"
