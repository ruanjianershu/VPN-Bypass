import Foundation

/// Pure process-list classification used as a hint for tunnel-interface detection.
///
/// Cisco's `vpnagentd` remains resident even when Cisco is disconnected, so an active
/// OpenConnect process must win over that background agent.
enum VPNProcessDetector {
    static func classify(_ processList: String) -> VPNType? {
        let output = processList.lowercased()

        if output.contains("/openconnect") || output.contains(" openconnect ") {
            return .openConnect
        }
        if output.contains("globalprotect") || output.contains("pangpa") || output.contains("pangps") {
            return .globalProtect
        }
        if output.contains("vpnagent") || output.contains("cisco") ||
            output.contains("anyconnect") || output.contains("secureclient") {
            return .ciscoAnyConnect
        }
        if output.contains("openvpn") {
            return .openVPN
        }
        if output.contains("wireguard") || output.contains("wg-go") {
            return .wireGuard
        }
        if output.contains("forticlient") || output.contains("fortitray") ||
            output.contains("fctservctl") {
            return .fortinet
        }
        if output.contains("zscaler") || output.contains("zstunnel") ||
            output.contains("zsatunnel") || output.contains("trptunnel") ||
            output.contains("upmservicecontroller") {
            return .zscaler
        }
        if output.contains("cloudflare") || output.contains("warp-cli") ||
            output.contains("warp-svc") {
            return .cloudflareWARP
        }
        if output.contains("pulsesecure") || output.contains("dsaccessservice") ||
            output.contains("pulseuisvc") {
            return .pulseSecure
        }
        if output.contains("endpoint_security_vpn") || output.contains("tracsrvwrapper") ||
            output.contains("cpdaapp") || output.contains("cpefrd") {
            return .checkPoint
        }

        return nil
    }
}
