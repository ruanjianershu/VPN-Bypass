# OpenConnect runtime notices

VPN Bypass distributes a separately verified OpenConnect runtime.  The runtime
is built from the locked sources in `OpenConnectRuntime/runtime-lock.json`; the
lock is the authoritative list of versions, URLs, SHA-256 digests, licenses,
and distributed dynamic libraries.

* OpenConnect 9.21 — LGPL-2.1-only
  * Source: <https://www.infradead.org/openconnect/download/openconnect-9.21.tar.gz>
  * SHA-256: `5b32369467db6e5f317aa1ed12cfcbb81ed00bdbc765450b6bfcbdc300944a58`
* vpnc-script revision `ce9e961bd0f6b867e1c7c35f78f6fb973f6ff101` — GPL-2.0-or-later
  * Source URL and digest are pinned in the lockfile.
  * The adapter persists the script's `VPNPID` and split-route variables so
    disconnect/recovery addresses the same route and resolver backup files;
    it never relies on a relauncher's parent PID.
* GMP, GnuTLS, Nettle, p11-kit, libffi, libxml2, stoken, gettext,
  CA certificates, libunistring, json-c, libidn2, libtasn1, libtommath,
  and libtomcrypt are
  locked build inputs. Only libraries named by an entry's `expectedDylibs`
  field are copied into the runtime; all source inputs remain hash-checked and
  are included in the corresponding-source archive under the SPDX licenses
  and exact SHA-256 digests recorded in the lockfile.

The corresponding source archive produced by
`scripts/collect-openconnect-sources.sh` contains the locked source inputs,
build scripts, lockfile, and the applicable license texts.  No system or
Homebrew library is bundled by the runtime build.
