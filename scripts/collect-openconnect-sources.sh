#!/bin/zsh
set -euo pipefail

version=""; source_root=""; output="dist"
while (( $# )); do
  case "$1" in
    --version) version="$2"; shift 2;;
    --source-root) source_root="$2"; shift 2;;
    --output) output="$2"; shift 2;;
    *) print -u2 "unknown argument: $1"; exit 2;;
  esac
done
[[ -n "$version" && -n "$source_root" && -d "$source_root" ]] || { print -u2 "--version and an existing --source-root are required"; exit 2; }
repo_root="${0:A:h:h}"
lock="$repo_root/OpenConnectRuntime/runtime-lock.json"
PYTHON_BIN="${PYTHON_BIN:-/usr/bin/python3}"
[[ -x "$PYTHON_BIN" ]] || { print -u2 "python3 is required"; exit 1; }
mkdir -p "$output"
bundle="$(mktemp -d)"; trap 'rm -rf "$bundle"' EXIT
mkdir -p "$bundle/VPN-Bypass-$version-openconnect-sources"
"$PYTHON_BIN" - "$lock" "$source_root" <<'PY'
import hashlib, json, os, sys
lock=json.load(open(sys.argv[1])); root=os.path.abspath(sys.argv[2])
items=[('openconnect', lock['openConnect']), ('vpncScript', lock['vpncScript'])]
items.extend((item['name'], item) for item in lock['dependencies'])
for name,item in items:
    path=os.path.join(root,name)
    if not os.path.isfile(path) or os.path.islink(path):
        raise SystemExit(f'missing locked source input: {name}')
    digest=hashlib.sha256(open(path,'rb').read()).hexdigest()
    if digest != item['sha256']:
        raise SystemExit(f'locked source hash mismatch: {name}')
PY
cp "$lock" "$bundle/VPN-Bypass-$version-openconnect-sources/"
cp -R "$source_root/." "$bundle/VPN-Bypass-$version-openconnect-sources/sources/"
cp "$repo_root/scripts/build-openconnect-runtime-native.sh" "$repo_root/scripts/merge-openconnect-runtime.sh" "$repo_root/scripts/verify-openconnect-runtime.sh" "$repo_root/scripts/collect-openconnect-sources.sh" "$bundle/VPN-Bypass-$version-openconnect-sources/"
cp "$repo_root/ThirdParty/OpenConnect/NOTICE.md" "$bundle/VPN-Bypass-$version-openconnect-sources/"
"$PYTHON_BIN" "$repo_root/scripts/extract-openconnect-license-texts.py" \
  "$lock" "$source_root" "$bundle/VPN-Bypass-$version-openconnect-sources/license-texts"
cp "$repo_root/scripts/extract-openconnect-license-texts.py" "$bundle/VPN-Bypass-$version-openconnect-sources/"
tar -cJf "$output/VPN-Bypass-$version-openconnect-sources.tar.xz" -C "$bundle" "VPN-Bypass-$version-openconnect-sources"
"$PYTHON_BIN" - "$lock" "$output/VPN-Bypass-$version-runtime.spdx.json" "$version" <<'PY'
import json,sys
lock=json.load(open(sys.argv[1])); version=sys.argv[3]
packages=[]
for item in [lock['openConnect'],lock['vpncScript'],*lock['dependencies']]:
  packages.append({'name':item.get('name','openconnect' if 'openConnect' in lock and item is lock['openConnect'] else 'vpnc-script'),'versionInfo':item.get('version',item.get('revision')),'downloadLocation':item['url'],'licenseConcluded':item['license'],'checksums':[{'algorithm':'SHA256','checksumValue':item['sha256']}]})
json.dump({'spdxVersion':'SPDX-2.3','dataLicense':'CC0-1.0','SPDXID':'SPDXRef-DOCUMENT','name':f'VPN-Bypass-{version}-runtime','documentNamespace':f'https://github.com/GeiserX/VPN-Bypass/runtime/{version}','packages':packages},open(sys.argv[2],'w'),indent=2)
PY
print "source archive and SPDX manifest written to $output"
