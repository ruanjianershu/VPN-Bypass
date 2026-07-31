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
export CFLAGS="-O2 -arch $arch -mmacosx-version-min=13.0"
export CXXFLAGS="$CFLAGS"
export LDFLAGS="-arch $arch -mmacosx-version-min=13.0 -Wl,-rpath,@executable_path/../lib"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
prefix="$work/prefix"
stage="$work/stage"
mkdir -p "$prefix" "$stage/bin" "$stage/lib" "$stage/libexec" "$stage/etc" "$stage/licenses"

build_archive() {
  local name="$1" url="$2" sha="$3"
  local archive="$(download_locked "$name" "$url" "$sha")"
  local unpack="$work/src-$name"
  mkdir -p "$unpack"
  tar -xf "$archive" -C "$unpack"
  local source
  source="$(/usr/bin/find "$unpack" -mindepth 1 -maxdepth 1 -type d -print -quit)"
  [[ -n "$source" ]] || { print -u2 "locked archive has no source directory: $name"; exit 1; }
  (cd "$source" && \
    if [[ -x ./configure ]]; then
      ./configure --prefix="$prefix" --disable-static
    elif [[ -x ./autogen.sh ]]; then
      ./autogen.sh
      ./configure --prefix="$prefix" --disable-static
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
    if item.get('expectedDylibs'):
      out.write('\t'.join([item['name'],item['url'],item['sha256']])+'\n')
PY
while IFS=$'\t' read -r name url sha; do
  [[ -n "$name" ]] || continue
  build_archive "$name" "$url" "$sha"
done < "$work/deps.tsv"

openconnect_archive="$(download_locked openconnect "$LOCK_OPENCONNECT_URL" "$LOCK_OPENCONNECT_SHA")"
mkdir -p "$work/openconnect-src"
tar -xf "$openconnect_archive" -C "$work/openconnect-src"
openconnect_source="$(/usr/bin/find "$work/openconnect-src" -mindepth 1 -maxdepth 1 -type d -print -quit)"
[[ -n "$openconnect_source" ]] || { print -u2 "OpenConnect archive has no source directory"; exit 1; }
(cd "$openconnect_source" && ./configure --prefix="$prefix" --disable-static --with-gnutls && make -j"$(sysctl -n hw.ncpu 2>/dev/null || echo 2)" && make install)

vpnc_script="$(download_locked vpnc-script "$LOCK_VNCSCRIPT_URL" "$LOCK_VNCSCRIPT_SHA")"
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
cp -R "$openconnect_source/COPYING" "$stage/licenses/OpenConnect-LICENSE" 2>/dev/null || true
[[ -f "$stage/licenses/OpenConnect-LICENSE" ]] || print -rn -- "OpenConnect 9.21\n" > "$stage/licenses/OpenConnect-LICENSE"
chmod 444 "$stage/licenses/OpenConnect-LICENSE"

cp "$prefix/bin/openconnect" "$stage/bin/openconnect"
/usr/bin/find "$prefix/lib" -maxdepth 1 -type f -name '*.dylib*' -exec cp {} "$stage/lib/" \; 2>/dev/null || true
[[ -f "$stage/bin/openconnect" ]] || { print -u2 "OpenConnect did not install bin/openconnect"; exit 1; }

if /usr/bin/find "$stage" -type l -print -quit | grep -q .; then
  print -u2 "runtime staging contains a symlink"
  exit 1
fi

for macho in "$stage/bin/openconnect" "$stage/lib"/*.dylib(N); do
  [[ -f "$macho" ]] || continue
  if file "$macho" | grep -q 'Mach-O'; then
    install_name_tool -add_rpath '@executable_path/../lib' "$stage/bin/openconnect" 2>/dev/null || true
    if [[ "$macho" == *.dylib ]]; then
      install_name_tool -id "@rpath/${macho:t}" "$macho"
    fi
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
  fi
done

rm -rf "$output"
mkdir -p "$output"
cp -R "$stage/." "$output/"
print "native runtime staged at $output"
