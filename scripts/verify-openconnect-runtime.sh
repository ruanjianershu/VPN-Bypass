#!/bin/zsh
set -euo pipefail
PATH="/usr/bin:/bin:/usr/sbin:/sbin:${PATH:-}"

root=""; expected_arch=""; require_root=0
while (( $# )); do
  case "$1" in
    --expected-arch) expected_arch="$2"; shift 2 ;;
    --require-root) require_root=1; shift ;;
    --*) print -u2 "unknown argument: $1"; exit 2 ;;
    *) [[ -z "$root" ]] || { print -u2 "runtime root specified twice"; exit 2; }; root="$1"; shift ;;
  esac
done
[[ -n "$root" && -d "$root" ]] || { print -u2 "runtime root is required"; exit 2; }
root="${root:A}"
fixture="${OPENCONNECT_RUNTIME_TEST_FIXTURE:-0}"
PYTHON_BIN="${PYTHON_BIN:-/usr/bin/python3}"
[[ -x "$PYTHON_BIN" ]] || { print -u2 "python3 is required"; exit 1; }

/usr/bin/find "$root" -type l -print -quit | /usr/bin/grep -q . && { print -u2 "runtime contains symlink"; exit 1; } || true
allowed() {
  case "$1" in
    manifest.json|bin/openconnect|libexec/vpn-bypass-vpnc-adapter|libexec/vpnc-script|etc/ca-bundle.pem|licenses/*|notices/*|lib/*.dylib) return 0;;
    *) return 1;;
  esac
}
while IFS= read -r runtime_path; do
  rel="${runtime_path#$root/}"
  allowed "$rel" || { print -u2 "extra runtime file: $rel"; exit 1; }
done < <(/usr/bin/find "$root" -type f -print)
while IFS= read -r runtime_path; do
  rel="${runtime_path#$root/}"
  case "$rel" in
    bin|lib|libexec|etc|licenses|notices|licenses/*|notices/*) ;;
    *) print -u2 "extra runtime directory: $rel"; exit 1;;
  esac
done < <(/usr/bin/find "$root" -type d -mindepth 1 -print)
while IFS= read -r directory; do
  rel="${directory#$root/}"
  [[ "$directory" == "$root" ]] && rel="."
  owner="$(/usr/bin/stat -f '%u:%g:%Lp' "$directory")"
  if (( require_root )); then
    [[ "$owner" == 0:0:* ]] || { print -u2 "runtime directory is not root:wheel: $rel"; exit 1; }
  fi
  mode="${owner##*:}"
  (( (8#$mode & 8#022) == 0 && (8#$mode & ~8#755) == 0 )) || { print -u2 "runtime directory mode is unsafe: $rel"; exit 1; }
done < <(print -r -- "$root"; /usr/bin/find "$root" -type d -mindepth 1 -print)
[[ -f "$root/manifest.json" ]] || { print -u2 "manifest missing"; exit 1; }

is_system_dependency() {
  local dependency="$1"
  [[ "$dependency" == /usr/lib/* || "$dependency" == /System/Library/* ]] || return 1
  [[ "$dependency" != *"//"* && "$dependency" != *"/./"* && "$dependency" != *"/../"* && "$dependency" != */. && "$dependency" != */.. ]]
}

"$PYTHON_BIN" - "$root" "$fixture" "$require_root" "$expected_arch" <<'PY'
import hashlib,json,os,stat,subprocess,sys
root=sys.argv[1]; fixture=sys.argv[2]=='1'; require_root=sys.argv[3]=='1'; expected_arch=sys.argv[4]
manifest=json.load(open(os.path.join(root,'manifest.json')))
assert manifest.get('version')==1 and manifest.get('openConnectVersion')
assert manifest.get('architectures')==([expected_arch] if expected_arch else ['arm64','x86_64'])
entries=manifest.get('files'); assert isinstance(entries,list) and entries
paths=set()
for e in entries:
  p=e.get('path'); assert isinstance(p,str) and p and p==os.path.normpath(p) and not p.startswith('/') and not p.startswith('../') and '/../' not in p
  assert p not in paths; paths.add(p)
  assert e.get('sha256') and len(e['sha256'])==64 and e['sha256']==e['sha256'].lower() and all(c in '0123456789abcdef' for c in e['sha256'])
  full=os.path.join(root,p); assert os.path.isfile(full) and not os.path.islink(full), p
  mode=stat.S_IMODE(os.stat(full).st_mode); assert mode==e.get('mode') and mode&0o022==0, p
  if require_root: assert os.stat(full).st_uid==0 and os.stat(full).st_gid==0, p
  assert hashlib.sha256(open(full,'rb').read()).hexdigest()==e['sha256'], p
  if e['kind'] in ('executable','dylib'): assert e.get('architectures')==([expected_arch] if expected_arch else ['arm64','x86_64'])
  else: assert e.get('architectures') is None
required={'bin/openconnect','libexec/vpnc-script','etc/ca-bundle.pem'}
if not expected_arch: required.add('libexec/vpn-bypass-vpnc-adapter')
assert required.issubset(paths)
assert any(e['kind']=='dylib' and e['path'].startswith('lib/') for e in entries)
assert any(e['kind']=='notice' and (e['path'].startswith('licenses/') or e['path'].startswith('notices/')) for e in entries)
actual=[]
for dirpath,_,names in os.walk(root):
  for n in names:
    rel=os.path.relpath(os.path.join(dirpath,n),root)
    if rel!='manifest.json': actual.append(rel)
assert set(actual)==paths, (set(actual)-paths,paths-set(actual))
if not fixture:
  for path in actual:
    full=os.path.join(root,path)
    is_macho='Mach-O' in subprocess.check_output(['/usr/bin/file',full],text=True)
    kind=next(e['kind'] for e in entries if e['path']==path)
    if is_macho and kind not in ('executable','dylib'):
      raise SystemExit(f'Mach-O file has non-binary manifest kind: {path}')
    if kind in ('executable','dylib') and not is_macho:
      raise SystemExit(f'binary manifest entry is not Mach-O: {path}')
PY

if [[ "$fixture" != 1 ]]; then
  while IFS= read -r runtime_path; do
    [[ "$(/usr/bin/file "$runtime_path")" == *Mach-O* ]] || continue
    rel="${runtime_path#$root/}"
    case "$rel" in
      bin/openconnect|libexec/vpn-bypass-vpnc-adapter|lib/*.dylib) ;;
      *) print -u2 "unexpected Mach-O runtime file: $rel"; exit 1 ;;
    esac
    while IFS= read -r dependency; do
      [[ -n "$dependency" ]] || continue
      basename="${dependency:t}"
      if is_system_dependency "$dependency"; then
        continue
      fi
      case "$dependency" in
        @rpath/*)
          [[ -f "$root/lib/$basename" ]] || { print -u2 "unresolved @rpath dependency: $dependency"; exit 1; }
          ;;
        @loader_path/*|@executable_path/*|@*) print -u2 "forbidden non-rpath dependency: $dependency"; exit 1;;
        /opt/homebrew/*|/usr/local/*|/*) print -u2 "non-system absolute dependency: $dependency"; exit 1;;
        *) print -u2 "unrecognized dependency: $dependency"; exit 1;;
      esac
    done < <(/usr/bin/otool -L "$runtime_path" | /usr/bin/awk '/^[[:space:]]/ {print $1}')
    if [[ "$runtime_path" == "$root/lib/"*.dylib ]]; then
      dylib_id="$(/usr/bin/otool -D "$runtime_path" | /usr/bin/awk '/^@/ {print}' | /usr/bin/sort -u)"
      [[ "$dylib_id" == "@rpath/${runtime_path:t}" ]] || { print -u2 "unexpected dylib ID: $runtime_path"; exit 1; }
    fi
    minos="$(/usr/bin/vtool -show-build "$runtime_path" | /usr/bin/awk '/minos/{print $2; exit}')"
    "$PYTHON_BIN" - "$minos" <<'PY' || { print -u2 "deployment target above 13: $runtime_path"; exit 1; }
import sys
value=sys.argv[1]
try:
  major, minor = (int(x) for x in value.split('.', 1))
except Exception:
  raise SystemExit(1)
raise SystemExit(0 if (major, minor) <= (13, 0) else 1)
PY
    slices=(arm64 x86_64)
    [[ -n "$expected_arch" ]] && slices=("$expected_arch")
    for slice in "${slices[@]}"; do
      slice_minos="$(/usr/bin/vtool -show-build -arch "$slice" "$runtime_path" 2>/dev/null | /usr/bin/awk '/minos/{print $2; exit}')"
      [[ -n "$slice_minos" ]] || { print -u2 "missing $slice build version: $runtime_path"; exit 1; }
      "$PYTHON_BIN" - "$slice_minos" <<'PY' || { print -u2 "slice deployment target above 13: $runtime_path"; exit 1; }
import sys
try:
  major, minor = (int(x) for x in sys.argv[1].split('.', 1))
except Exception:
  raise SystemExit(1)
raise SystemExit(0 if (major, minor) <= (13, 0) else 1)
PY
    done
    actual_arches="$(/usr/bin/lipo -archs "$runtime_path" 2>/dev/null || true)"
    [[ -n "$actual_arches" ]] || { print -u2 "cannot read exact architectures: $runtime_path"; exit 1; }
    "$PYTHON_BIN" - "$actual_arches" "$expected_arch" <<'PY' || { print -u2 "wrong or unexpected architecture set: $runtime_path"; exit 1; }
import sys
actual = tuple(sorted(sys.argv[1].split()))
expected = tuple(sorted((sys.argv[2],) if sys.argv[2] else ("arm64", "x86_64")))
raise SystemExit(0 if actual == expected else 1)
PY
    rpaths="$(/usr/bin/otool -l "$runtime_path" | /usr/bin/awk '/LC_RPATH/{seen=1;next} seen && /path/{print $2;seen=0}' | /usr/bin/sort -u)"
    if [[ "$runtime_path" == "$root/bin/openconnect" ]]; then
      [[ "$rpaths" == '@executable_path/../lib' ]] || { print -u2 "unexpected executable rpath"; exit 1; }
    else
      [[ -z "$rpaths" ]] || { print -u2 "unexpected rpath outside bin/openconnect: $runtime_path"; exit 1; }
    fi
  done < <(/usr/bin/find "$root" -type f -print)
  "$PYTHON_BIN" - "$root" <<'PY'
import json, os, subprocess, sys
root=sys.argv[1]
manifest=json.load(open(os.path.join(root,'manifest.json')))
entries={e['path']:e for e in manifest['files']}
dylibs={os.path.basename(path):path for path,e in entries.items() if e['kind']=='dylib' and path.startswith('lib/')}
def is_system_dependency(dep):
    components=dep.split('/')
    return (dep.startswith('/') and len(components)>=4 and
            components[1:3] in (['usr','lib'], ['System','Library']) and
            all(component not in ('','.','..') for component in components[1:]))
for path,e in entries.items():
    if e['kind'] not in ('executable','dylib'):
        continue
    full=os.path.join(root,path)
    try:
        lines=subprocess.check_output(['/usr/bin/otool','-L',full],text=True,stderr=subprocess.STDOUT).splitlines()
    except Exception as exc:
        raise SystemExit(f'cannot inspect {path}: {exc}')
    actual=[]
    for line in lines:
        if not line[:1].isspace():
            continue
        dep=line.strip().split(' (compatibility',1)[0]
        if not dep: continue
        actual.append(dep)
        if is_system_dependency(dep): continue
        if not dep.startswith('@rpath/'):
            raise SystemExit(f'forbidden dependency {dep} in {path}')
        base=os.path.basename(dep)
        if base not in dylibs or not os.path.isfile(os.path.join(root,dylibs[base])):
            raise SystemExit(f'unresolved dependency {dep} in {path}')
    declared=[d for d in (e.get('dependencies') or []) if not is_system_dependency(d)]
    for dep in declared:
        if dep not in actual:
            raise SystemExit(f'declared dependency missing from load commands: {dep} in {path}')
    for dep in actual:
        if dep.startswith('@rpath/') and dep not in declared:
            raise SystemExit(f'undeclared dependency in manifest: {dep} in {path}')
PY
fi

print "runtime verification passed: $root"
