#!/bin/zsh
set -euo pipefail

repo_root="${0:A:h:h:h}"
verify_script="$repo_root/scripts/verify-openconnect-runtime.sh"
[[ -x "$verify_script" ]] || { print -u2 "missing verifier"; exit 1; }
rg -q 'otool -D' "$verify_script"
rg -q '@loader_path' "$verify_script"
rg -q 'LC_RPATH' "$verify_script"

fixture="$(mktemp -d)"
trap 'rm -rf "$fixture"' EXIT
mkdir -p "$fixture"/bin "$fixture"/lib "$fixture"/libexec "$fixture"/etc "$fixture"/licenses/gmp
print -rn -- '#!/bin/sh\n' > "$fixture/libexec/vpnc-script"
print -rn -- 'notice\n' > "$fixture/licenses/NOTICE.md"
print -rn -- 'gmp notice\n' > "$fixture/licenses/gmp/COPYING"
print -rn -- 'cert\n' > "$fixture/etc/ca-bundle.pem"
chmod 555 "$fixture/libexec/vpnc-script"
chmod 444 "$fixture/licenses/NOTICE.md" "$fixture/licenses/gmp/COPYING" "$fixture/etc/ca-bundle.pem"

# A fixture mode is deliberately explicit: it validates the filesystem policy
# without pretending that text files are signed Mach-O runtime binaries.
print -rn -- 'fixture' > "$fixture/bin/openconnect"
print -rn -- 'fixture' > "$fixture/libexec/vpn-bypass-vpnc-adapter"
print -rn -- 'fixture-dylib' > "$fixture/lib/libopenconnect.5.dylib"
chmod 555 "$fixture/bin/openconnect" "$fixture/libexec/vpn-bypass-vpnc-adapter"
chmod 444 "$fixture/lib/libopenconnect.5.dylib"
python3 - "$fixture" <<'PY'
import hashlib, json, os, sys
root=sys.argv[1]
files=[]
for rel, kind, mode in [
    ("bin/openconnect","executable",0o555),
    ("lib/libopenconnect.5.dylib","dylib",0o444),
    ("libexec/vpn-bypass-vpnc-adapter","executable",0o555),
    ("libexec/vpnc-script","script",0o555),
    ("etc/ca-bundle.pem","certificate",0o444),
    ("licenses/NOTICE.md","notice",0o444),
    ("licenses/gmp/COPYING","notice",0o444),
]:
    data=open(os.path.join(root, rel),'rb').read()
    files.append({"path":rel,"kind":kind,"sha256":hashlib.sha256(data).hexdigest(),"mode":mode,"architectures":None if kind in {"script","certificate","notice"} else ["arm64","x86_64"],"installName":None,"dependencies":None})
json.dump({"version":1,"openConnectVersion":"9.21","architectures":["arm64","x86_64"],"files":files},open(os.path.join(root,"manifest.json"),"w"))
PY

if ! OPENCONNECT_RUNTIME_TEST_FIXTURE=1 "$verify_script" "$fixture"; then
    print -u2 "valid fixture rejected"
    exit 1
fi

chmod 775 "$fixture/licenses/gmp"
if OPENCONNECT_RUNTIME_TEST_FIXTURE=1 "$verify_script" "$fixture"; then
    print -u2 "unsafe nested directory mode accepted"
    exit 1
fi
chmod 755 "$fixture/licenses/gmp"

mkdir -p "$fixture/unknown-dir"
if OPENCONNECT_RUNTIME_TEST_FIXTURE=1 "$verify_script" "$fixture"; then
    print -u2 "extra directory accepted"
    exit 1
fi
rmdir "$fixture/unknown-dir"

chmod 644 "$fixture/bin/openconnect"
print -rn -- 'changed' >> "$fixture/bin/openconnect"
if OPENCONNECT_RUNTIME_TEST_FIXTURE=1 "$verify_script" "$fixture"; then
    print -u2 "hash mutation accepted"
    exit 1
fi

rm -f "$fixture/bin/openconnect"
ln -s ../licenses/NOTICE.md "$fixture/bin/openconnect"
if OPENCONNECT_RUNTIME_TEST_FIXTURE=1 "$verify_script" "$fixture"; then
    print -u2 "symlink mutation accepted"
    exit 1
fi

rm -f "$fixture/bin/openconnect"
print -rn -- 'fixture' > "$fixture/bin/openconnect"
chmod 575 "$fixture/bin/openconnect"
if OPENCONNECT_RUNTIME_TEST_FIXTURE=1 "$verify_script" "$fixture"; then
    print -u2 "unsafe mode mutation accepted"
    exit 1
fi

print "verify-openconnect-runtime: mutation checks passed"
