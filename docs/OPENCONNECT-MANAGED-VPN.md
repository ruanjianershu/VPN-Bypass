# Managed OpenConnect VPN

VPN Bypass can manage one AnyConnect-compatible OpenConnect tunnel itself. This mode is designed for VPN services that allow OpenConnect-compatible clients and where Cisco Secure Client is not required by policy.

It gives VPN Bypass one owner for the VPN process and one owner for split routing:

- the app stores the non-secret profile;
- the password is saved only in the user Keychain;
- the privileged helper installs and verifies the bundled OpenConnect runtime;
- the helper starts exactly one foreground OpenConnect process;
- VPN Bypass applies Direct CIDR and suffix routes after the tunnel is ready and repairs them after network changes.

Do not use this mode against a VPN service that requires Cisco Secure Client specifically, device posture checks, a proprietary extension, or a client certificate flow that your administrator does not permit with OpenConnect.

## Configure the profile

Open Settings → OpenConnect and configure one profile:

- server URL: an HTTPS AnyConnect-compatible endpoint;
- username: your VPN account name;
- compatibility preset: Cisco Secure Client 5 for macOS unless your provider documents another OpenConnect-compatible profile;
- optional TLS certificate pin;
- auto-connect at login and auto-reconnect according to your preference.

The profile is non-secret. Exported configuration must not contain a password, cookie, session token, or generated VPN secret.

## Password lifecycle

Save the VPN password from the app UI. VPN Bypass writes it to the macOS Keychain and retrieves it only when starting a managed connection.

The helper receives the password through a private request and writes it to the OpenConnect process through stdin. It is never supplied in argv, never written into the profile, and never intentionally logged. Authentication failures are treated as user-actionable failures, not as a reason to retry forever with the same bad password.

If you change the VPN password, update it in Settings → OpenConnect before reconnecting.

## Cisco Secure Client conflict behavior

Cisco Secure Client and managed OpenConnect must not own the same VPN session at the same time. When managed OpenConnect is enabled and you explicitly connect from VPN Bypass, VPN Bypass first asks Cisco's command-line client to disconnect if Cisco is currently connected, then starts the managed OpenConnect tunnel.

If you manually reconnect Cisco later, disconnect managed OpenConnect first. The intended steady state is one VPN owner, not two competing clients.

## Login auto-connect and manual disconnect

When auto-connect at login is enabled, VPN Bypass starts the managed tunnel after app launch and network availability. It waits for helper/runtime readiness first, then connects and reapplies Direct routes.

Manual Disconnect is respected. After you click Disconnect, auto-reconnect is suppressed until you explicitly click Connect again or until the next app launch.

## Reconnect backoff

Transient failures such as network changes, Wi-Fi interruption, sleep/wake, and temporary server failure enter a bounded reconnect backoff. The controller converges back to one healthy OpenConnect process and reapplies Direct state when the network returns.

Authentication rejection is different: it stops reconnect and asks you to update credentials.

## Direct CIDR examples

Direct CIDR routes bypass the VPN and go out through the physical local gateway. Add them in Custom mode as Direct rules or through the relevant Direct route configuration.

Common private-network examples:

```text
172.16.0.0/12
22.50.0.0/16
```

Use CIDR notation for ranges. For many hosts in `22.50.x.x`, a single `22.50.0.0/16` Direct CIDR covers the whole range.

ICMP timeout is not by itself proof that routing failed. Some internal hosts drop ping. Prefer checking:

```bash
route -n get <direct-ip-inside-22-50-range>
curl -v --connect-timeout 5 https://<your-internal-service>
```

The route check should show the physical interface/gateway for Direct CIDR traffic.

## Suffix semantics

Direct suffix rules cover the root domain and all subdomains:

```text
example.test
*.example.test
.example.test
```

Those normalize to the same suffix rule. The rule matches:

```text
example.test
api.example.test
deep.api.example.test
```

For Direct suffix routing, VPN Bypass installs a scoped macOS resolver and listens only on loopback. When an A record is returned, it installs the direct host route before releasing the DNS answer to the application. If the answer contains a CNAME that points outside the original suffix, the target name is registered so the follow-up lookup stays on the intended Direct path.

## IPv4-only suffix Direct behavior

Suffix Direct routing is IPv4-only. Matching A answers receive host routes. Matching AAAA queries return no data rather than accidentally sending IPv6 traffic through an unintended path.

If an app must use the suffix rule, make sure it is not forcing IPv6-only connectivity for that destination.

## DoH and Secure DNS limitation

Browser or application DNS-over-HTTPS, DNS-over-TLS, and other Secure DNS modes can bypass macOS scoped resolvers. If an app performs its own encrypted DNS lookup, VPN Bypass may not see the suffix query and cannot install the pre-answer Direct host route.

Disable Secure DNS/DoH inside apps whose suffix rules must be handled by VPN Bypass.

## TLS certificate pin replacement

If you enable TLS certificate pinning, the pin must match the current VPN server certificate. A changed pin fails closed: VPN Bypass will not silently connect to a different certificate.

When the VPN service intentionally rotates its certificate:

1. disconnect managed OpenConnect;
2. confirm the new certificate through a trusted out-of-band source;
3. replace the stored pin in Settings → OpenConnect;
4. connect once manually and verify the tunnel.

Do not paste certificate pins into issues, logs, screenshots, or exported configuration.

## Helper/runtime integrity remediation

The bundled OpenConnect runtime is verified before installation and again before helper use. The helper refuses:

- missing runtime files;
- wrong owner or mode;
- unexpected architecture slices;
- unexpected dynamic-library dependencies;
- manifest hash drift;
- runtime replacement while a managed session or recoverable journal is present.

If the UI reports helper/runtime integrity failure:

1. disconnect the VPN and quit VPN Bypass;
2. make sure no `openconnect` process remains;
3. reinstall or run the helper/runtime readiness action from the app;
4. if using a local acceptance build, run `make brew-install-local` only after the system is clean.

## Local Homebrew acceptance install

For development acceptance, use:

```bash
make brew-install-local
open -a "VPN Bypass"
```

This target builds a local ad-hoc signed DMG, generates an untracked temporary cask under `.build/local-cask/`, installs that exact artifact through Homebrew Cask, verifies the installed app signature, and checks that the bundled OpenConnect manifest matches the helper-compiled digest.

It does not update the production cask version/hash, tag a release, publish anything, or push to GitHub.

## Live acceptance harness

After installing a local build and configuring the profile, run:

```bash
Tests/Live/openconnect-managed-acceptance.command
```

The harness is guided and real-password-free. It records:

- route-selection evidence;
- scoped DNS evidence;
- OpenConnect process identity;
- `utun` readiness;
- packet-capture counts on the physical and tunnel interfaces;
- end-to-end HTTPS reachability for user-supplied probes;
- optional disposable-canary leak-scan results.

Reports are written under:

```text
~/Library/Logs/VPNBypass/Acceptance/
```

Never commit acceptance reports. They are redacted by default but may still contain environment-specific hostnames or network names.

## Uninstall cleanup

Uninstalling the app removes the application bundle and normal user data through Homebrew Cask zap or manual deletion. The helper's cleanup path removes only VPN Bypass-owned managed OpenConnect state:

- owned OpenConnect process state;
- owned session journals;
- owned scoped resolver files;
- owned Direct host routes.

Borrowed routes/resolvers are preserved. User Keychain items and exported configs remain under user control; remove them manually if you no longer need the profile.
