#!/bin/zsh
set -euo pipefail
PATH="/usr/bin:/bin:/usr/sbin:/sbin:${PATH:-}"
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
allowed_directory() {
  case "$1" in
    bin|lib|libexec|etc|licenses|notices|licenses/*|notices/*) return 0 ;;
    *) return 1 ;;
  esac
}
check_root() {
  local root="$1"
  /usr/bin/find "$root" -type l -print -quit | /usr/bin/grep -q . && { print -u2 "native runtime contains symlink"; exit 1; } || true
  while IFS= read -r runtime_path; do
    local rel="${runtime_path#$root/}"
    [[ "$rel" == "$root" ]] && continue
    allowed_path "$rel" || { print -u2 "unexpected runtime path: $rel"; exit 1; }
  done < <(/usr/bin/find "$root" -type f -print)
  while IFS= read -r runtime_path; do
    local rel="${runtime_path#$root/}"
    allowed_directory "$rel" || { print -u2 "unexpected runtime directory: $rel"; exit 1; }
  done < <(/usr/bin/find "$root" -type d -mindepth 1 -print)
  [[ -f "$root/bin/openconnect" && -f "$root/libexec/vpnc-script" && -f "$root/etc/ca-bundle.pem" ]] || {
    print -u2 "native runtime is incomplete"; exit 1;
  }
}
check_root "$arm64"; check_root "$x86_64"

delete_all_rpaths() {
  local macho="$1" rpath
  while IFS= read -r rpath; do
    [[ -n "$rpath" ]] || continue
    /usr/bin/install_name_tool -delete_rpath "$rpath" "$macho" 2>/dev/null || true
  done < <(/usr/bin/otool -l "$macho" | /usr/bin/awk '/LC_RPATH/{seen=1;next} seen && /path/{print $2;seen=0}' | /usr/bin/sort -u)
}

tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/lib" "$tmp/libexec" "$tmp/etc" "$tmp/licenses" "$tmp/notices"

paths=()
while IFS= read -r runtime_path; do
  [[ "${runtime_path#$arm64/}" == manifest.json ]] && continue
  paths+=("${runtime_path#$arm64/}")
done < <(/usr/bin/find "$arm64" -type f -print)
while IFS= read -r runtime_path; do
  rel="${runtime_path#$x86_64/}"
  [[ "$rel" == manifest.json ]] && continue
  if (( ${paths[(I)$rel]} == 0 )); then paths+=("$rel"); fi
done < <(/usr/bin/find "$x86_64" -type f -print)
for rel in "${paths[@]}"; do
  a="$arm64/$rel"; b="$x86_64/$rel"; out="$tmp/$rel"
  [[ -f "$a" && -f "$b" ]] || { print -u2 "native roots differ: $rel"; exit 1; }
  mkdir -p "$out:h"
  if /usr/bin/file "$a" | /usr/bin/grep -q 'Mach-O' && /usr/bin/file "$b" | /usr/bin/grep -q 'Mach-O'; then
    /usr/bin/lipo -create "$a" "$b" -output "$out"
    /usr/bin/codesign --force --sign - "$out"
  else
    /usr/bin/cmp -s "$a" "$b" || { print -u2 "non-Mach-O input differs: $rel"; exit 1; }
    cp "$a" "$out"
  fi
  chmod "$(/usr/bin/stat -f '%Lp' "$a")" "$out"
done

[[ -n "$adapter" ]] || { print -u2 "--adapter must point to the universal trusted adapter"; exit 1; }
[[ -f "$adapter" && "$(/usr/bin/file "$adapter")" == *Mach-O* ]] || { print -u2 "adapter is not a Mach-O"; exit 1; }
cp "$adapter" "$tmp/libexec/vpn-bypass-vpnc-adapter"
delete_all_rpaths "$tmp/libexec/vpn-bypass-vpnc-adapter"
chmod 555 "$tmp/libexec/vpn-bypass-vpnc-adapter"
/usr/bin/codesign --force --sign - "$tmp/libexec/vpn-bypass-vpnc-adapter"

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
        out=subprocess.check_output(['/usr/bin/otool','-L',path],text=True,stderr=subprocess.DEVNULL)
        for line in out.splitlines():
          if not line[:1].isspace():
            continue
          dep=line.strip().split(' (compatibility',1)[0]
          if dep:
            deps.append(dep)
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
