#!/bin/zsh
set -euo pipefail
umask 022

usage() {
  print -u2 "usage: $0 --arch arm64|x86_64 --lock FILE --output DIR [--cache DIR]"
  exit 2
}

arch=""
lockfile=""
output=""
cache="${OPENCONNECT_RUNTIME_CACHE:-}"
while (( $# )); do
  case "$1" in
    --arch) (( $# >= 2 )) || usage; arch="$2"; shift 2 ;;
    --lock) (( $# >= 2 )) || usage; lockfile="$2"; shift 2 ;;
    --output) (( $# >= 2 )) || usage; output="$2"; shift 2 ;;
    --cache) (( $# >= 2 )) || usage; cache="$2"; shift 2 ;;
    *) usage ;;
  esac
done
[[ "$arch" == arm64 || "$arch" == x86_64 ]] || usage
[[ -n "$lockfile" && -f "$lockfile" && -n "$output" ]] || usage
[[ "$(uname -m)" == "$arch" ]] || { print -u2 "native builder must run on $arch (host: $(uname -m))"; exit 1; }

command -v curl >/dev/null || { print -u2 "curl is required"; exit 1; }
PYTHON_BIN="${PYTHON_BIN:-/usr/bin/python3}"
[[ -x "$PYTHON_BIN" ]] || { print -u2 "python3 is required"; exit 1; }
command -v tar >/dev/null || { print -u2 "tar is required"; exit 1; }

lockfile="${lockfile:A}"
repo_root="${lockfile:h:h}"
[[ -n "$cache" ]] || cache="$repo_root/.build/openconnect-runtime/sources"
cache="${cache:A}"
mkdir -p "$cache" "$output"
output="${output:A}"

while IFS= read -r assignment; do eval "$assignment"; done < <("$PYTHON_BIN" - "$lockfile" <<'PY'
import json, shlex, sys
lock=json.load(open(sys.argv[1]))
items=[("openconnect", lock["openConnect"]), ("vpncScript", lock["vpncScript"])] + [(x["name"],x) for x in lock["dependencies"]]
for name,item in items:
    url=item["url"]
    digest=item["sha256"]
    key = "VNCSCRIPT" if name == "vpncScript" else name.replace('-','_').upper()
    print(f"LOCK_{key}_URL={shlex.quote(url)}")
    print(f"LOCK_{key}_SHA={shlex.quote(digest)}")
PY
)

download_locked() {
  local name="$1" url="$2" expected="$3"
  local destination="$cache/$name"
  if [[ ! -f "$destination" || "$(shasum -a 256 "$destination" | awk '{print $1}')" != "$expected" ]]; then
    rm -f "$destination"
    curl --fail --location --proto '=https' --tlsv1.2 --retry 2 "$url" -o "$destination"
  fi
  [[ "$(shasum -a 256 "$destination" | awk '{print $1}')" == "$expected" ]] || {
    print -u2 "locked hash mismatch: $name"
    exit 1
  }
  print "$destination"
}

export MACOSX_DEPLOYMENT_TARGET=13.0
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
prefix="$work/prefix"
stage="$work/stage"
mkdir -p "$prefix" "$stage/bin" "$stage/lib" "$stage/libexec" "$stage/etc" "$stage/licenses"

# All configure/pkg-config probes must resolve against the throwaway prefix.
# In particular, do not let an inherited Homebrew CPATH/LIBRARY_PATH or
# pkg-config search path silently pull a host library into the runtime.
unset CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH OBJC_INCLUDE_PATH OBJCPLUS_INCLUDE_PATH
unset LIBRARY_PATH DYLD_LIBRARY_PATH DYLD_FALLBACK_LIBRARY_PATH
build_tool_path="${OPENCONNECT_BUILD_TOOL_PATH:-}"
if [[ -n "$build_tool_path" ]]; then
  IFS=: read -rA build_tool_dirs <<< "$build_tool_path"
  for build_tool_dir in "${build_tool_dirs[@]}"; do
    [[ -n "$build_tool_dir" && "$build_tool_dir" == /* && "$build_tool_dir" != *$'\n'* && "$build_tool_dir" != *$'\r'* ]] || {
      print -u2 "OPENCONNECT_BUILD_TOOL_PATH must contain absolute tool directories"
      exit 1
    }
  done
  export PATH="$prefix/bin:$build_tool_path:/usr/bin:/bin:/usr/sbin:/sbin"
else
  export PATH="$prefix/bin:/usr/bin:/bin:/usr/sbin:/sbin"
fi
command -v pkg-config >/dev/null || {
  print -u2 "pkg-config is required; set OPENCONNECT_BUILD_TOOL_PATH to a trusted tool directory"
  exit 1
}
export PKG_CONFIG_PATH="$prefix/lib/pkgconfig"
export PKG_CONFIG_LIBDIR="$prefix/lib/pkgconfig"
export CPPFLAGS="-I$prefix/include"
export CFLAGS="-O2 -arch $arch -mmacosx-version-min=13.0 -I$prefix/include"
export CXXFLAGS="$CFLAGS"
export LDFLAGS="-L$prefix/lib -arch $arch -mmacosx-version-min=13.0 -Wl,-rpath,@executable_path/../lib"

build_archive() {
  local name="$1" url="$2" sha="$3"
  local archive="$(download_locked "$name" "$url" "$sha")"
  local unpack="$work/src-$name"
  local configure_args=(--prefix="$prefix" --disable-static)
  if [[ "$name" == "p11-kit" ]]; then
    configure_args+=(--without-trust-paths)
  fi
  if [[ "$name" == "libxml2" ]]; then
    configure_args+=(--without-python)
  fi
  mkdir -p "$unpack"
  tar -xf "$archive" -C "$unpack"
  local source
  source="$(/usr/bin/find "$unpack" -mindepth 1 -maxdepth 1 -type d -print -quit)"
  [[ -n "$source" ]] || { print -u2 "locked archive has no source directory: $name"; exit 1; }
  local build_source="$source"
  if [[ "$name" == "gettext" ]]; then
    build_source="$source/gettext-runtime"
    [[ -d "$build_source" ]] || { print -u2 "gettext archive is missing gettext-runtime"; exit 1; }
    configure_args+=(--disable-java)
  fi
  (cd "$build_source" && \
    if [[ -x ./configure ]]; then
      ./configure "${configure_args[@]}"
    elif [[ -x ./autogen.sh ]]; then
      ./autogen.sh
      ./configure "${configure_args[@]}"
    elif [[ -f CMakeLists.txt ]]; then
      cmake -S . -B build -DCMAKE_INSTALL_PREFIX="$prefix" -DBUILD_SHARED_LIBS=ON
      cmake --build build --parallel
      cmake --install build
      return
    else
      print -u2 "unsupported locked source build system: $name"
      exit 1
    fi
    make -j"$(sysctl -n hw.ncpu 2>/dev/null || echo 2)"
    make install
  )
}

# Build dependencies in lock order.  There is intentionally no bottle or
# Homebrew fallback: every byte in the final payload must come from this lock.
"$PYTHON_BIN" - "$lockfile" "$work/deps.tsv" <<'PY'
import json, sys
lock=json.load(open(sys.argv[1]))
with open(sys.argv[2],'w') as out:
  for item in lock['dependencies']:
    out.write('\t'.join([item['name'],item['url'],item['sha256'], '1' if item.get('expectedDylibs') else '0'])+'\n')
PY
while IFS=$'\t' read -r name url sha should_build; do
  [[ -n "$name" ]] || continue
  download_locked "$name" "$url" "$sha" >/dev/null
  [[ "$should_build" == 1 ]] && build_archive "$name" "$url" "$sha"
done < "$work/deps.tsv"

openconnect_archive="$(download_locked openconnect "$LOCK_OPENCONNECT_URL" "$LOCK_OPENCONNECT_SHA")"
mkdir -p "$work/openconnect-src"
tar -xf "$openconnect_archive" -C "$work/openconnect-src"
openconnect_source="$(/usr/bin/find "$work/openconnect-src" -mindepth 1 -maxdepth 1 -type d -print -quit)"
[[ -n "$openconnect_source" ]] || { print -u2 "OpenConnect archive has no source directory"; exit 1; }
(cd "$openconnect_source" && ./configure --prefix="$prefix" --disable-static --with-gnutls --with-vpnc-script=/Library/PrivilegedHelperTools/com.geiserx.vpnbypass.openconnect-runtime/libexec/vpnc-script && make -j"$(sysctl -n hw.ncpu 2>/dev/null || echo 2)" && make install)

vpnc_script="$(download_locked vpncScript "$LOCK_VNCSCRIPT_URL" "$LOCK_VNCSCRIPT_SHA")"
cp "$vpnc_script" "$stage/libexec/vpnc-script"
chmod 555 "$stage/libexec/vpnc-script"

cert_sha="$("$PYTHON_BIN" - "$lockfile" <<'PY'
import json,sys
for item in json.load(open(sys.argv[1]))['dependencies']:
  if item['name']=='ca-certificates': print(item['sha256']); break
PY
)"
cert_url="$("$PYTHON_BIN" - "$lockfile" <<'PY'
import json,sys
for item in json.load(open(sys.argv[1]))['dependencies']:
  if item['name']=='ca-certificates': print(item['url']); break
PY
)"
cp "$(download_locked ca-certificates "$cert_url" "$cert_sha")" "$stage/etc/ca-bundle.pem"
chmod 444 "$stage/etc/ca-bundle.pem"

# Keep the complete legal notice files for every locked input in the runtime,
# not only OpenConnect's top-level COPYING file.  The extractor is deliberately
# fail-closed for malformed archives and never synthesizes a license fallback.
"$PYTHON_BIN" "$repo_root/scripts/extract-openconnect-license-texts.py" \
  "$lockfile" "$cache" "$stage/licenses"
openconnect_license="$(/usr/bin/find "$stage/licenses/openconnect" -type f -print | LC_ALL=C sort | /usr/bin/head -n 1)"
[[ -n "$openconnect_license" && -f "$openconnect_license" ]] || {
  print -u2 "OpenConnect source is missing its extracted license text"
  exit 1
}
cp "$openconnect_license" "$stage/licenses/OpenConnect-LICENSE"
chmod 444 "$stage/licenses/OpenConnect-LICENSE"

cp "$prefix/sbin/openconnect" "$stage/bin/openconnect"
typeset -a expected_dylibs
while IFS= read -r dylib; do expected_dylibs+=("$dylib"); done < <("$PYTHON_BIN" - "$lockfile" <<'PY'
import json,sys
lock=json.load(open(sys.argv[1]))
print("\n".join(lock['openConnect'].get('expectedDylibs', [])))
for item in lock['dependencies']:
  print("\n".join(item.get('expectedDylibs', [])))
PY
)
for dylib in "${expected_dylibs[@]}"; do
  [[ -n "$dylib" ]] || continue
  source="$prefix/lib/$dylib"
  [[ -e "$source" ]] || source="$(/usr/bin/find "$prefix/lib" -type f -name "$dylib" -print -quit)"
  [[ -n "$source" && -e "$source" ]] || { print -u2 "locked dylib was not built: $dylib"; exit 1; }
  cp "$source" "$stage/lib/$dylib"
done
[[ -f "$stage/bin/openconnect" ]] || { print -u2 "OpenConnect did not install sbin/openconnect"; exit 1; }

if /usr/bin/find "$stage" -type l -print -quit | grep -q .; then
  print -u2 "runtime staging contains a symlink"
  exit 1
fi

is_expected_dylib() {
  local needle="$1"
  for item in "${expected_dylibs[@]}"; do [[ "$item" == "$needle" ]] && return 0; done
  return 1
}

is_system_dependency() {
  local dependency="$1"
  [[ "$dependency" == /usr/lib/* || "$dependency" == /System/Library/* ]] || return 1
  [[ "$dependency" != *"//"* && "$dependency" != *"/./"* && "$dependency" != *"/../"* && "$dependency" != */. && "$dependency" != */.. ]]
}

delete_all_rpaths() {
  local macho="$1" rpath
  while IFS= read -r rpath; do
    [[ -n "$rpath" ]] || continue
    install_name_tool -delete_rpath "$rpath" "$macho" 2>/dev/null || true
  done < <(otool -l "$macho" | awk '/LC_RPATH/{seen=1;next} seen && /path/{print $2;seen=0}')
}

rewrite_dependencies() {
  local macho="$1" dependency basename
  while IFS= read -r dependency; do
    [[ -n "$dependency" ]] || continue
    basename="${dependency:t}"
    if is_system_dependency "$dependency"; then
      continue
    fi
    case "$dependency" in
      @rpath/*)
        is_expected_dylib "$basename" || { print -u2 "unlocked @rpath dependency $dependency in $macho"; exit 1; }
        [[ -f "$stage/lib/$basename" ]] || { print -u2 "unresolved @rpath dependency $dependency"; exit 1; }
        ;;
      /opt/homebrew/*|/usr/local/*)
        print -u2 "Homebrew dependency is forbidden: $dependency"; exit 1 ;;
      *)
        is_expected_dylib "$basename" || { print -u2 "unlocked dependency $dependency in $macho"; exit 1; }
        [[ -f "$stage/lib/$basename" ]] || { print -u2 "unresolved dependency $dependency"; exit 1; }
        install_name_tool -change "$dependency" "@rpath/$basename" "$macho"
        ;;
    esac
  done < <(otool -L "$macho" | tail -n +2 | awk '{print $1}')
}

for macho in "$stage/bin/openconnect" "$stage/lib"/*.dylib(N); do
  [[ -f "$macho" ]] || continue
  if file "$macho" | grep -q 'Mach-O'; then
    rewrite_dependencies "$macho"
    delete_all_rpaths "$macho"
    if [[ "$macho" == "$stage/bin/openconnect" ]]; then
      install_name_tool -add_rpath '@executable_path/../lib' "$macho"
    elif [[ "$macho" == *.dylib ]]; then
      install_name_tool -id "@rpath/${macho:t}" "$macho"
    fi
    actual_arches="$(lipo -archs "$macho" 2>/dev/null || true)"
    [[ "$actual_arches" == "$arch" ]] || { print -u2 "wrong or unexpected native architecture set: $macho"; exit 1; }
    codesign --force --sign - "$macho"
    minos="$(vtool -show-build "$macho" | awk '/minos/{print $2; exit}')"
    "$PYTHON_BIN" - "$minos" <<'PY' || { print -u2 "runtime Mach-O deployment target is above macOS 13: $macho"; exit 1; }
import sys
try:
  major, minor = (int(x) for x in sys.argv[1].split('.', 1))
except Exception:
  raise SystemExit(1)
raise SystemExit(0 if (major, minor) <= (13, 0) else 1)
PY
    if [[ "$macho" == *.dylib ]]; then
      otool -D "$macho" | tail -n +2 | grep -qx "@rpath/${macho:t}" || { print -u2 "unexpected dylib id: $macho"; exit 1; }
    fi
  fi
done

"$PYTHON_BIN" - "$stage" "$arch" <<'PY'
import hashlib, json, os, stat, subprocess, sys
root, arch = sys.argv[1], sys.argv[2]
files=[]
for directory, _, names in os.walk(root):
  for name in sorted(names):
    path=os.path.join(directory,name); rel=os.path.relpath(path,root)
    if rel == 'manifest.json': continue
    if rel == 'bin/openconnect': kind='executable'; architectures=[arch]; install=None
    elif rel.startswith('lib/') and rel.endswith('.dylib'): kind='dylib'; architectures=[arch]; install='@rpath/'+name
    elif rel == 'libexec/vpnc-script': kind='script'; architectures=None; install=None
    elif rel.startswith('etc/'): kind='certificate'; architectures=None; install=None
    else: kind='notice'; architectures=None; install=None
    dependencies=None
    if kind in ('executable','dylib'):
      try:
        dependencies=[line.strip().split(' (compatibility',1)[0] for line in subprocess.check_output(['otool','-L',path],text=True).splitlines()[1:] if line.strip()]
      except Exception:
        dependencies=[]
    files.append({'path':rel,'kind':kind,'sha256':hashlib.sha256(open(path,'rb').read()).hexdigest(),'mode':stat.S_IMODE(os.stat(path).st_mode),'architectures':architectures,'installName':install,'dependencies':dependencies})
json.dump({'version':1,'openConnectVersion':'9.21','architectures':[arch],'files':sorted(files,key=lambda x:x['path'])},open(os.path.join(root,'manifest.json'),'w'),sort_keys=True,indent=2)
PY
chmod 444 "$stage/manifest.json"

rm -rf "$output"
mkdir -p "$output"
cp -R "$stage/." "$output/"
print "native runtime staged at $output"
