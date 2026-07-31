#!/bin/zsh
set -euo pipefail
umask 022

arm64=""; x86_64=""; output=""; adapter=""
while (( $# )); do
  case "$1" in
    --arm64) arm64="$2"; shift 2 ;;
    --x86_64) x86_64="$2"; shift 2 ;;
    --adapter) adapter="$2"; shift 2 ;;
    --output) output="$2"; shift 2 ;;
    *) print -u2 "unknown argument: $1"; exit 2 ;;
  esac
done
[[ -d "$arm64" && -d "$x86_64" && -n "$output" ]] || { print -u2 "both native roots and --output are required"; exit 2; }
arm64="${arm64:A}"; x86_64="${x86_64:A}"; output="${output:A}"
PYTHON_BIN="${PYTHON_BIN:-/usr/bin/python3}"
[[ -x "$PYTHON_BIN" ]] || { print -u2 "python3 is required"; exit 1; }

allowed_path() {
  case "$1" in
    manifest.json|bin/openconnect|libexec/vpnc-script|etc/ca-bundle.pem|licenses/*|notices/*|lib/*.dylib) return 0 ;;
    *) return 1 ;;
  esac
}
check_root() {
  local root="$1"
  /usr/bin/find "$root" -type l -print -quit | grep -q . && { print -u2 "native runtime contains symlink"; exit 1; } || true
  while IFS= read -r path; do
    local rel="${path#$root/}"
    [[ "$rel" == "$root" ]] && continue
    allowed_path "$rel" || { print -u2 "unexpected runtime path: $rel"; exit 1; }
  done < <(/usr/bin/find "$root" -type f -print)
  [[ -f "$root/bin/openconnect" && -f "$root/libexec/vpnc-script" && -f "$root/etc/ca-bundle.pem" ]] || {
    print -u2 "native runtime is incomplete"; exit 1;
  }
}
check_root "$arm64"; check_root "$x86_64"

tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/lib" "$tmp/libexec" "$tmp/etc" "$tmp/licenses" "$tmp/notices"

paths=()
while IFS= read -r path; do
  [[ "${path#$arm64/}" == manifest.json ]] && continue
  paths+=("${path#$arm64/}")
done < <(/usr/bin/find "$arm64" -type f -print)
while IFS= read -r path; do
  rel="${path#$x86_64/}"
  [[ "$rel" == manifest.json ]] && continue
  if (( ${paths[(I)$rel]} == 0 )); then paths+=("$rel"); fi
done < <(/usr/bin/find "$x86_64" -type f -print)
for rel in "${paths[@]}"; do
  a="$arm64/$rel"; b="$x86_64/$rel"; out="$tmp/$rel"
  [[ -f "$a" && -f "$b" ]] || { print -u2 "native roots differ: $rel"; exit 1; }
  mkdir -p "$out:h"
  if file "$a" | grep -q 'Mach-O' && file "$b" | grep -q 'Mach-O'; then
    lipo -create "$a" "$b" -output "$out"
    codesign --force --sign - "$out"
  else
    cmp -s "$a" "$b" || { print -u2 "non-Mach-O input differs: $rel"; exit 1; }
    cp "$a" "$out"
  fi
  chmod "$(stat -f '%Lp' "$a")" "$out"
done

[[ -n "$adapter" ]] || { print -u2 "--adapter must point to the universal trusted adapter"; exit 1; }
[[ -f "$adapter" && "$(file "$adapter")" == *Mach-O* ]] || { print -u2 "adapter is not a Mach-O"; exit 1; }
cp "$adapter" "$tmp/libexec/vpn-bypass-vpnc-adapter"
chmod 555 "$tmp/libexec/vpn-bypass-vpnc-adapter"
codesign --force --sign - "$tmp/libexec/vpn-bypass-vpnc-adapter"

"$PYTHON_BIN" - "$tmp" <<'PY'
import hashlib, json, os, stat, subprocess, sys
root=sys.argv[1]
files=[]
for dirpath, _, names in os.walk(root):
  for name in sorted(names):
    path=os.path.join(dirpath,name); rel=os.path.relpath(path,root)
    if rel == 'manifest.json': continue
    mode=stat.S_IMODE(os.stat(path).st_mode)
    if rel.startswith('bin/') or rel.startswith('lib/'):
      kind='executable' if rel=='bin/openconnect' else 'dylib'; arch=['arm64','x86_64']
      install='@rpath/'+name if kind=='dylib' else None
      deps=[]
      try:
        out=subprocess.check_output(['otool','-L',path],text=True,stderr=subprocess.DEVNULL)
        deps=[line.strip().split(' (compatibility')[0] for line in out.splitlines()[1:] if line.strip()]
      except Exception: pass
    elif rel=='libexec/vpn-bypass-vpnc-adapter': kind='executable'; arch=['arm64','x86_64']; install=None; deps=[]
    elif rel=='libexec/vpnc-script': kind='script'; arch=None; install=None; deps=None
    elif rel.startswith('etc/'): kind='certificate'; arch=None; install=None; deps=None
    else: kind='notice'; arch=None; install=None; deps=None
    files.append({'path':rel,'kind':kind,'sha256':hashlib.sha256(open(path,'rb').read()).hexdigest(),'mode':mode,'architectures':arch,'installName':install,'dependencies':deps})
json.dump({'version':1,'openConnectVersion':'9.21','architectures':['arm64','x86_64'],'files':sorted(files,key=lambda x:x['path'])},open(os.path.join(root,'manifest.json'),'w'),sort_keys=True,indent=2)
PY
chmod 444 "$tmp/manifest.json"
rm -rf "$output"; mkdir -p "$output"; cp -R "$tmp/." "$output/"
print "universal runtime staged at $output"
