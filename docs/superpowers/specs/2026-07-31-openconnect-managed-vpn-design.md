# OpenConnect-Managed VPN Design

**Date:** 2026-07-31

**Status:** Approved in conversation; awaiting written-spec review

**Scope:** VPN Bypass manages an OpenConnect AnyConnect tunnel and applies its existing Direct routing rules after the tunnel is ready.

## Context

VPN Bypass currently manages kernel routes around a VPN owned by another client. That works only when the VPN client leaves those routes alone. Cisco Secure Client continuously audits the route table and deletes routes that are not part of its policy, so a successful `route add` can disappear immediately while VPN Bypass still shows stale internal state.

An on-device compatibility test established that OpenConnect 9.21 can:

- authenticate to the same AnyConnect-compatible service;
- establish CSTP and DTLS;
- create a working `utun` interface and full-tunnel default route; and
- preserve a Direct route through the physical gateway.

The selected solution replaces Cisco as the active VPN client. VPN Bypass becomes the single control plane for OpenConnect lifecycle, route application, scoped DNS, status, and recovery. It does not become a packet tunnel or transparent proxy.

## Goals

- Connect to an AnyConnect-compatible VPN through OpenConnect.
- Launch VPN Bypass at user login and connect in the background.
- Store the VPN password only in macOS Keychain.
- Avoid passwords, session cookies, and authentication headers in configuration, process arguments, logs, exports, and diagnostics.
- Apply Direct domain, suffix, IP, and CIDR rules only after the OpenConnect tunnel is ready.
- Preserve existing live suffix behavior, including root domains, subdomains, and CNAME targets.
- Reconnect after transient network or process failures without retrying permanent authentication failures.
- Show the difference between tunnel health and routing health.
- Clean up owned routes, resolver files, runtime files, and OpenConnect on an intentional stop or app exit.
- Continue using the existing privileged helper and remain free of Network Extension entitlements.

## Non-Goals

- Running Cisco Secure Client and OpenConnect as simultaneous primary VPNs.
- Modifying, patching, or reverse-engineering Cisco Secure Client.
- Bundling a private VPN account, server address, username, password, or cookie.
- Executing a user-writable Homebrew OpenConnect binary as root.
- Supporting arbitrary OpenConnect command-line options or user-supplied scripts.
- Treating ICMP timeout by itself as proof that routing failed.
- Changing existing routing semantics for users who do not enable OpenConnect management.

## Approach Decision

### Selected: integrate lifecycle management into VPN Bypass

The main app owns configuration, Keychain access, the connection state machine, UI, and coordination with `RouteManager`. The privileged helper starts, stops, and inspects OpenConnect because tunnel creation requires root. This produces one coherent status model and enables safe automatic startup and recovery.

### Rejected: standalone launchd wrapper

A separate daemon or shell script would be quick to prototype but would split password retrieval, process state, logs, recovery, and UI across independent systems. It would also make the existing route lifecycle harder to coordinate.

### Rejected: external OpenConnect GUI

Leaving connection ownership to a second GUI would minimize code changes but would not provide reliable login-time connection, credential handling, conflict management, or failure classification inside VPN Bypass.

## Architecture

```text
User login
    |
    v
VPN Bypass main app
    |-- OpenConnectProfileStore ----> non-secret config.json
    |-- OpenConnectCredentialStore -> macOS Keychain
    |-- OpenConnectController ------> connection state machine
    |                                  |
    |                                  v
    |                         authenticated XPC
    |                                  |
    v                                  v
RouteManager <---------------- privileged helper
    |                                  |
    |                                  v
Direct routes + scoped DNS        OpenConnect process
                                       |
                                       v
                                  VPN utun + default route
```

### `OpenConnectProfile`

The non-secret profile is part of VPN Bypass configuration and contains:

- a stable profile UUID;
- display name;
- HTTPS server URL, including an optional port and path/group;
- username;
- protocol fixed to AnyConnect;
- an allowlisted compatibility preset;
- auto-connect-at-login setting;
- auto-reconnect setting; and
- enabled/disabled state.

The server URL must use `https`, have a valid hostname, and contain no embedded credentials. The username and URL are data, not command fragments. Import/export may include this profile but never its password or runtime session data.

The first compatibility preset uses the tested Cisco Secure Client 5 macOS user-agent and OpenConnect OS identity. These values are internal, typed constants rather than free-form command arguments. Additional identities require new allowlisted presets and tests.

The initial scope supports one enabled managed profile. The model may use a stable profile ID so Keychain storage does not need to change if multi-profile support is added later.

### `OpenConnectCredentialStore`

The main app accesses Keychain through a small protocol-backed component so it can be unit tested without touching the real Keychain.

- Keychain service: `com.geiserx.vpn-bypass.openconnect`
- Keychain account: the profile UUID
- Keychain class: `kSecClassGenericPassword`
- Accessibility: `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`
- Operations: save, replace, read, and delete

The item is accessible only to the signed main application. The design intentionally does not require `userPresence`, because an interactive biometric/password gate would make login-time background connection impossible. Passwords are never stored in `Config`, `UserDefaults`, Beads, shell history, environment variables, or files. Deleting a profile deletes its Keychain item. Importing a profile leaves it in a “password required” state.

### `OpenConnectController`

`OpenConnectController` is a focused coordinator rather than another responsibility inside `RouteManager`. It owns:

- the connection state;
- user intent, including manual-disconnect suppression;
- startup preflight;
- Cisco conflict handling;
- calls to the privileged helper;
- tunnel-readiness observation;
- reconnect scheduling; and
- sanitized connection errors.

It exposes immutable state to SwiftUI and sends explicit tunnel-ready/tunnel-down events to `RouteManager`. It does not construct kernel routes or manage scoped DNS itself.

### Component boundaries

OpenConnect support must not be added directly to the already large `RouteManager`, `SettingsView`, or `HelperManager` implementations. The intended seams are:

| Responsibility | Focused unit |
|---|---|
| Non-secret profile and config migration | `OpenConnectProfile` |
| Keychain CRUD | `OpenConnectCredentialStore` |
| Pure transitions and retry timing | `OpenConnectStateMachine` and `OpenConnectRetryPolicy` |
| Lifecycle orchestration | `OpenConnectController` |
| Strongly typed XPC requests and status | `OpenConnectIPC` |
| Main-app XPC adapter | `OpenConnectHelperClient` |
| Helper-side process, payload, lease, and journal ownership | `OpenConnectProcessService` |
| Route/DNS handoff into existing behavior | `SplitRouteSessionController` |
| Settings and menu presentation | focused OpenConnect views |

`HelperTool` remains a thin authenticated forwarding surface. `RouteManager` exposes narrow apply/remove/status operations used by `SplitRouteSessionController`; it does not learn how to launch or authenticate OpenConnect. Each boundary is protocol-backed where operating-system behavior must be replaced by fakes in tests.

### Privileged helper

The existing cdhash-pinned XPC helper gains a narrow OpenConnect interface:

- start a validated profile with one-shot password bytes;
- request an intentional stop;
- return sanitized process status; and
- return a sanitized failure category and diagnostic tail.

Production must not run `/opt/homebrew/bin/openconnect`, `/usr/local/bin/openconnect`, or their dynamic libraries as root. Those Homebrew trees are controlled by the logged-in user, so a user could replace an executable or dependency between releases and obtain root execution.

The release instead carries a versioned, universal OpenConnect runtime payload: OpenConnect, the fixed `vpnc-script`, and its complete non-system dynamic-library closure. The release process records the corresponding source and license material. During privileged-helper installation or update, the payload is copied atomically into `/Library/PrivilegedHelperTools/com.geiserx.vpnbypass.openconnect-runtime`, then made `root:wheel` and non-writable by group or world. A manifest protected by the installed app/helper trust chain records every relative path, file type, mode, and SHA-256 hash. No payload entry may be a symbolic link.

Before every start, the helper uses `lstat` and verifies the root owner, modes, regular-file type, manifest hash, and dynamic-library closure. Any mismatch fails closed. OpenConnect is invoked directly from this trusted directory through `Process` or `posix_spawn`; a shell is never used. The helper does not load executables or libraries from Homebrew at runtime.

The helper builds arguments from validated typed fields and does not accept arbitrary arguments, executable paths, environment overrides, or script paths from the UI or configuration. It fixes `--protocol=anyconnect`, `--non-inter`, `--passwd-on-stdin`, and the trusted `vpnc-script`. It rejects NUL, CR, LF, control characters, overlong values, embedded URL credentials, and values that could be interpreted as options. The child receives a minimal environment with `DYLD_*`, `LD_*`, and proxy variables removed, uses a root-owned working directory, and has core dumps disabled.

The password is delivered to OpenConnect only through a dedicated standard-input pipe with `--passwd-on-stdin`. It never appears in `argv`. The XPC operation accepts bounded bytes rather than a Swift `String`, raw argument array, or `[String: Any]`. The main app reads the Keychain item only for a connection attempt, sends it over the authenticated XPC connection, and discards its copy after the reply. The helper writes UTF-8 password bytes plus one newline, closes the pipe, and discards its copy. A password containing NUL, CR, or LF is rejected. Memory copies cannot be guaranteed to disappear immediately, but their lifetime and scope must be minimized.

The sensitive XPC methods require the connection's nonzero kernel audit token and a matching pinned cdhash. Unlike lower-risk compatibility paths in the existing helper, they have no PID-based fallback. XPC classes and payload sizes are allowlisted on both sides.

Normal TLS certificate validation remains enabled. The UI cannot request certificate-check bypass. If a deployment requires a server-certificate pin, the profile accepts only a validated OpenConnect fingerprint format after explicit user confirmation. A changed fingerprint fails closed and requires a new confirmation.

The helper keeps OpenConnect in the foreground and owns the child `Process` and process group; it does not use `--background`. It also owns a root-only runtime directory under `/var/run`, with mode `0700`. Session and transient diagnostic files use mode `0600`, are created without following links, and are written atomically. Each start receives an unguessable session ID. A process is stopped only when its PID, executable identity, start time, and session ID match the helper's live record, preventing PID reuse from targeting an unrelated process. Stop sends INT for OpenConnect's graceful teardown, then TERM and finally KILL after bounded waits, only to the process group created for that managed session.

OpenConnect output is treated as sensitive. Before any text is returned to the app or written to the normal VPN Bypass log, it is filtered for passwords, cookies, authorization headers, token-bearing protocol headers, and username fields. Runtime diagnostics are size bounded and removed on a clean stop.

The app renews a short managed-session lease while it is alive. The helper journals the exact route and resolver resources created for that session. If the app crashes, the lease expires; the helper stops the managed OpenConnect process, invokes tunnel teardown, removes only the journaled VPN Bypass routes and marker-owned resolver files, and deletes runtime state. If the helper restarts, it performs the same orphan-session recovery before accepting another start. It never stops an unrelated user-launched OpenConnect process.

### `RouteManager` integration

OpenConnect owns the default VPN route and VPN DNS changes through the fixed Homebrew `vpnc-script`. VPN Bypass continues to own only the Direct routes, resolver files, DNS proxy, and other existing custom-route resources it creates.

The controller declares the tunnel ready only after:

- the helper reports a live OpenConnect process;
- the helper has observed and parsed a successful CSTP connection event and assigned tunnel address;
- a newly active VPN-like `utun` has an IPv4 address; and
- default-route inspection identifies that tunnel as the VPN egress.

DTLS is an optimization, not a readiness requirement; a healthy CSTP-only connection is valid. Internet reachability is diagnostic evidence, not a runtime readiness prerequisite, so a third-party test endpoint cannot prevent connection.

Before OpenConnect changes the default route, the controller records the physical route to every resolved VPN-server IP. After connection and every route refresh, those server IPs must still resolve through the physical interface and gateway. A server route entering the tunnel is a P0 recursion failure: the controller removes managed Direct state and stops the session rather than allowing an unstable self-tunnel.

After tunnel readiness, `RouteManager` refreshes the physical gateway and VPN interface, then applies the configured Direct rules through the existing helper paths. A route-application failure does not tear down an otherwise healthy VPN. Instead, the app enters a degraded state that reads “VPN connected, routing degraded,” records the failing destinations, and offers a retry.

On an expected stop, VPN Bypass first removes its routes and resolver files, then stops OpenConnect. On an unexpected tunnel loss, it immediately tears down its owned route/DNS state before scheduling a reconnect. The next successful connection performs a complete re-detection and re-apply; stale `utun` indices are never reused.

The initial Direct suffix implementation is explicitly IPv4-only. For a suffix assigned to Direct, the scoped DNS proxy suppresses matching AAAA answers so the application cannot silently prefer an IPv6 path that lacks a Direct route. The UI labels this limitation. Browser/application DNS-over-HTTPS remains outside scoped resolver control and must be disabled for rules that require suffix routing. IPv6 Direct routing can be designed separately.

### Cisco coexistence policy

Cisco may remain installed, but it is not allowed to remain connected while managed OpenConnect starts.

If the fixed Cisco CLI exists and Cisco is connected, VPN Bypass requests a normal Cisco disconnect and waits for the Cisco tunnel to disappear. It does not kill `vpnagentd`, alter Cisco binaries or extensions, or uninstall Cisco. If Cisco cannot disconnect within the timeout, OpenConnect startup stops with a visible conflict error instead of creating two competing tunnels.

## Connection State Machine

The user-visible states are:

- `disabled`
- `needsConfiguration`
- `needsCredential`
- `disconnected`
- `waitingForNetwork`
- `disconnectingConflictingVPN`
- `connecting`
- `connected`
- `connectedDegraded`
- `reconnecting(attempt, nextDelay)`
- `stopping`
- `authenticationFailed`
- `configurationFailed`
- `conflictFailed`
- `runtimeFailed`

Only the controller mutates connection state. Concurrent connect, disconnect, network-change, and status-refresh events are serialized. Each connection attempt has an identity; late results from a canceled or superseded attempt are ignored.

### Login startup

When launch-at-login and managed-profile auto-connect are enabled:

1. Wait for a usable physical network and local gateway.
2. Confirm the privileged helper is authoritative and ready.
3. Verify the trusted OpenConnect runtime payload and fixed `vpnc-script`.
4. Load the password from Keychain.
5. Disconnect a connected Cisco tunnel, if present.
6. Start OpenConnect and wait for tunnel readiness.
7. Apply Direct routes and scoped DNS.

No Mac administrator or VPN-password prompt is expected after the helper and Keychain item have been installed once.

### Manual intent

Clicking Disconnect suppresses automatic reconnect for the remainder of the current app session. It does not silently change the saved auto-connect-at-login preference. Clicking Connect clears the suppression. A new login session follows the saved preference.

### Reconnect

Unexpected network or OpenConnect process failures use delays of 2, 5, 10, 30, and 60 seconds, followed by 60-second retries. A new network path can bring a scheduled retry forward, but serialized attempt identities still prevent duplicate OpenConnect processes.

Authentication rejection, missing credentials, invalid profile data, missing binaries, and persistent Cisco conflict are not retried automatically. They require a user correction or explicit Connect action.

## Error Handling

Failures are classified before deciding whether to retry:

| Category | Examples | Automatic action |
|---|---|---|
| Prerequisite | helper unavailable, runtime integrity failure, invalid URL | stop and explain remediation |
| Credential | Keychain item missing | request password; no connection attempt |
| Authentication | rejected username/password, unsupported login flow | stop retries and notify |
| Conflict | Cisco fails to disconnect | stop and identify Cisco conflict |
| Transient network | DNS failure, transport timeout, Wi-Fi loss | clean up and reconnect with backoff |
| Tunnel readiness | process exits, no usable `utun`, default route never moves | clean up and reconnect with backoff |
| Routing degradation | one or more Direct routes/resolvers fail | keep VPN, show degraded routing, retry routing |

Every failed or canceled start cleans up any OpenConnect process and runtime files created by that attempt. Every teardown remains idempotent.

## User Interface

Settings gains a focused OpenConnect section:

- enable managed OpenConnect;
- server URL;
- username;
- Save/Replace Password;
- Remove Password;
- connect automatically at login;
- reconnect automatically;
- prerequisite status for OpenConnect and the helper; and
- sanitized last error.

The menu-bar view gains Connect/Disconnect and presents both dimensions of health:

- VPN disconnected;
- connecting/reconnecting;
- VPN connected and routes healthy;
- VPN connected but routing degraded; or
- action required.

The password field never displays an existing password. It only accepts a replacement and reports whether a Keychain item is present.

## Testing Strategy

### Unit tests

- profile decoding, validation, migration, and secret-free export;
- Keychain store behavior through an in-memory test implementation;
- all valid and invalid state transitions;
- attempt cancellation and stale-result rejection;
- reconnect delays and permanent-error suppression;
- trusted-runtime path, command construction, and argument validation;
- proof that password, cookie, and authorization values do not reach arguments or logs;
- sensitive-XPC fail-closed authorization and payload bounds;
- TLS fingerprint validation without an insecure fallback;
- Cisco conflict decision logic; and
- RouteManager event coordination.

### Helper integration tests

A fake process runner verifies:

- OpenConnect starts without a shell;
- the password is written only to standard input;
- the input pipe is closed after one write;
- runtime owner, mode, file type, manifest, dependency closure, and hashes are checked;
- symlinked, user-writable, or modified payloads fail closed;
- PID, executable identity, start time, session ID, and process-group ownership are checked;
- duplicate start requests do not create duplicate processes;
- stop and failed-start cleanup are idempotent; and
- diagnostic sanitization removes all defined secret forms;
- a forged bundle identifier, wrong cdhash, or missing audit token cannot call sensitive methods; and
- lease expiry and helper restart clean only the managed session's process and journaled resources.

### Live-device acceptance

Live tests use locally supplied profile data and Keychain credentials. No account data is committed.

1. Disconnect Cisco and establish CSTP/DTLS through OpenConnect.
2. Confirm the managed PID identity, CSTP event, assigned tunnel address, corresponding `utun`, default route through that `utun`, and a successful HTTPS request. DTLS may be absent.
3. Confirm every VPN-server IP remains routed through the physical interface and gateway, never through the tunnel.
4. Choose a default-route probe that is absent from Direct rules, DNS upstreams, and route caches; confirm it uses the OpenConnect `utun`.
5. Confirm configured Direct CIDRs use the physical interface and gateway with `route -n get`.
6. Capture a selected Direct target on the physical interface and prove that target is absent on the OpenConnect `utun`; capture a selected default target on the `utun` and prove it is not sent in clear on the physical interface.
7. Confirm `scutil --dns` contains the marker-owned scoped resolver. Use a system-resolver API or real application, not `dig` alone, to prove a root domain, multi-level subdomain, and out-of-suffix CNAME target receive Direct host routes before DNS answers are released.
8. Confirm matching AAAA answers are suppressed and the UI reports IPv4-only Direct suffix behavior. Disable browser/application DoH during suffix acceptance.
9. Confirm dynamic routes honor TTL and shared-IP ownership, and remove only after the last owner expires.
10. Distinguish route-selection proof from application reachability: an unresponsive ICMP or TCP target does not fail routing if route lookup and packet capture prove the intended egress. Separately exercise a known-open service for end-to-end reachability.
11. Interrupt and restore Wi-Fi, switch Wi-Fi, sleep/wake, kill the managed process, and temporarily make the VPN server unavailable. Confirm one process reconnects and all Direct state is reapplied against the new tunnel.
12. Supply a deliberately invalid password in a controlled test; confirm one authentication attempt and no automatic retry.
13. Manually disconnect; confirm no reconnect in the current app session and normal auto-connect on the next login.
14. Quit VPN Bypass; confirm the OpenConnect process, owned routes, DNS listener, resolver files, and runtime files are gone while pre-existing system routes and unrelated resolver files remain.
15. Force-kill the main app and restart the helper; confirm lease/orphan recovery removes the managed process and only its journaled resources.
16. Inspect `ps` arguments and environment, configuration, UserDefaults, exports, app logs, helper diagnostics, crash artifacts, and runtime files for password or session-cookie leakage.
17. Replace, chmod, or symlink a test runtime payload entry; confirm startup fails closed. Confirm a PID-reuse or pre-created-file test cannot overwrite an arbitrary file or kill an unrelated process.
18. Present a changed TLS certificate or configured fingerprint; confirm connection fails without an insecure downgrade.
19. Reboot and log in; confirm background connection and routing complete within 60 seconds of network availability without another administrator or VPN-password prompt.

For the current local environment, routing acceptance includes the configured Direct internal ranges. Actual server reachability is recorded separately because a destination firewall or upstream LAN route can reject traffic even when VPN Bypass selected the correct interface.

## Rollout and Compatibility

- Managed OpenConnect is opt-in. Existing Cisco and other-VPN detection and routing remain unchanged when it is disabled.
- The release packages a universal trusted OpenConnect runtime and its license/source notices. The app performs runtime-integrity and helper checks before enabling auto-connect.
- Existing Direct rules and scoped-DNS configuration are reused without migration.
- Config decoding supplies disabled defaults for new fields so older configuration remains valid.
- Credentials never participate in configuration migration.
- Cisco can remain installed as a fallback client, but the acceptance environment keeps it disconnected during OpenConnect operation.
- No RFC1918 or other private CIDR is made Direct by default. Only explicit user rules are applied, and teardown never removes a pre-existing system route merely because it overlaps a configured range.

## Completion Criteria

The feature is complete only when:

- OpenConnect can be configured without persisting a secret outside Keychain;
- root never executes user-writable OpenConnect code or dependencies;
- login startup connects without interactive authentication;
- tunnel health and routing health are reported separately;
- Direct CIDR and suffix rules persist for the lifetime of the OpenConnect tunnel;
- transient failures recover without duplicate processes or stale routes;
- permanent authentication failures do not loop;
- intentional stop and app exit leave no owned network state behind; and
- all unit, helper-integration, and live-device acceptance checks above pass.
