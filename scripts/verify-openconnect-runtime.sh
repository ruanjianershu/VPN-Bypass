#!/bin/zsh
set -euo pipefail

root=""; expected_arch=""
while (( $# )); do
  case "$1" in
    --expected-arch) expected_arch="$2"; shift 2 ;;
    --*) print -u2 "unknown argument: $1"; exit 2 ;;
    *) [[ -z "$root" ]] || { print -u2 "runtime root specified twice"; exit 2; }; root="$1"; shift ;;
  esac
done
[[ -n "$root" && -d "$root" ]] || { print -u2 "runtime root is required"; exit 2; }
root="${root:A}"
fixture="${OPENCONNECT_RUNTIME_TEST_FIXTURE:-0}"
PYTHON_BIN="${PYTHON_BIN:-/usr/bin/python3}"
[[ -x "$PYTHON_BIN" ]] || { print -u2 "python3 is required"; exit 1; }

/usr/bin/find "$root" -type l -print -quit | grep -q . && { print -u2 "runtime contains symlink"; exit 1; } || true
allowed() {
  case "$1" in
    manifest.json|bin/openconnect|libexec/vpn-bypass-vpnc-adapter|libexec/vpnc-script|etc/ca-bundle.pem|licenses/*|notices/*|lib/*.dylib) return 0;;
    *) return 1;;
  esac
}
while IFS= read -r path; do
  rel="${path#$root/}"
  allowed "$rel" || { print -u2 "extra runtime file: $rel"; exit 1; }
done < <(/usr/bin/find "$root" -type f -print)
while IFS= read -r path; do
  rel="${path#$root/}"
  case "$rel" in
    bin|lib|libexec|etc|licenses|notices) ;;
    *) print -u2 "extra runtime directory: $rel"; exit 1;;
  esac
done < <(/usr/bin/find "$root" -type d -mindepth 1 -print)
[[ -f "$root/manifest.json" ]] || { print -u2 "manifest missing"; exit 1; }

"$PYTHON_BIN" - "$root" "$fixture" <<'PY'
import hashlib,json,os,stat,sys
root=sys.argv[1]; fixture=sys.argv[2]=='1'
manifest=json.load(open(os.path.join(root,'manifest.json')))
assert manifest.get('version')==1 and manifest.get('openConnectVersion')
assert manifest.get('architectures')==['arm64','x86_64']
entries=manifest.get('files'); assert isinstance(entries,list) and entries
paths=set()
for e in entries:
  p=e.get('path'); assert isinstance(p,str) and p and p==os.path.normpath(p) and not p.startswith('/') and not p.startswith('../') and '/../' not in p
  assert p not in paths; paths.add(p)
  assert e.get('sha256') and len(e['sha256'])==64 and e['sha256']==e['sha256'].lower() and all(c in '0123456789abcdef' for c in e['sha256'])
  full=os.path.join(root,p); assert os.path.isfile(full) and not os.path.islink(full), p
  mode=stat.S_IMODE(os.stat(full).st_mode); assert mode==e.get('mode') and mode&0o022==0, p
  if not fixture: assert os.stat(full).st_uid==0 and os.stat(full).st_gid==0, p
  assert hashlib.sha256(open(full,'rb').read()).hexdigest()==e['sha256'], p
  if e['kind'] in ('executable','dylib'): assert e.get('architectures')==['arm64','x86_64']
  else: assert e.get('architectures') is None
required={'bin/openconnect','libexec/vpn-bypass-vpnc-adapter','libexec/vpnc-script','etc/ca-bundle.pem'}
assert required.issubset(paths)
assert any(e['kind']=='dylib' and e['path'].startswith('lib/') for e in entries)
assert any(e['kind']=='notice' and (e['path'].startswith('licenses/') or e['path'].startswith('notices/')) for e in entries)
actual=[]
for dirpath,_,names in os.walk(root):
  for n in names:
    rel=os.path.relpath(os.path.join(dirpath,n),root)
    if rel!='manifest.json': actual.append(rel)
assert set(actual)==paths, (set(actual)-paths,paths-set(actual))
PY

if [[ "$fixture" != 1 ]]; then
  for path in "$root/bin/openconnect" "$root/libexec/vpn-bypass-vpnc-adapter" "$root/lib"/*.dylib(N); do
    [[ -f "$path" ]] || continue
    file "$path" | grep -q 'Mach-O' || { print -u2 "non-Mach-O runtime binary: $path"; exit 1; }
    otool -L "$path" | tee /tmp/vpn-bypass-otool.$$.log | grep -Eq '/opt/homebrew|/usr/local|^.*[[:space:]]/[A-Za-z0-9_.-]' && {
      # System roots are the only absolute dependencies allowed.
      if grep -Ev '(/usr/lib/|/System/Library/|/usr/libexec/)' /tmp/vpn-bypass-otool.$$.log | grep -Eq '[[:space:]]/'; then
        print -u2 "non-system absolute dependency: $path"; rm -f /tmp/vpn-bypass-otool.$$.log; exit 1
      fi
    }
    rm -f /tmp/vpn-bypass-otool.$$.log
    minos="$(vtool -show-build "$path" | awk '/minos/{print $2; exit}')"
    "$PYTHON_BIN" - "$minos" <<'PY' || { print -u2 "deployment target above 13: $path"; exit 1; }
import sys
value=sys.argv[1]
try:
  major, minor = (int(x) for x in value.split('.', 1))
except Exception:
  raise SystemExit(1)
raise SystemExit(0 if (major, minor) <= (13, 0) else 1)
PY
    lipo_info="$(lipo -info "$path")"
    if [[ -n "$expected_arch" ]]; then
      [[ "$lipo_info" == *"$expected_arch"* ]] || { print -u2 "wrong architecture: $path"; exit 1; }
      other_arch="x86_64"; [[ "$expected_arch" == x86_64 ]] && other_arch="arm64"
      [[ "$lipo_info" != *"$other_arch"* ]] || { print -u2 "native payload unexpectedly contains $other_arch: $path"; exit 1; }
    else
      [[ "$lipo_info" == *arm64* && "$lipo_info" == *x86_64* ]] || { print -u2 "runtime is not universal: $path"; exit 1; }
    fi
    if [[ "$path" == "$root/bin/openconnect" ]]; then
      rpaths="$(otool -l "$path" | awk '/LC_RPATH/{seen=1;next} seen && /path/{print $2;seen=0}')"
      [[ "$rpaths" == '@executable_path/../lib' ]] || { print -u2 "unexpected executable rpath"; exit 1; }
    fi
  done
fi

print "runtime verification passed: $root"
