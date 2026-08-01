#!/bin/zsh
set -euo pipefail
umask 077

repo_root=${0:A:h:h:h}
report_root="$HOME/Library/Logs/VPNBypass/Acceptance"
timestamp=$(date "+%Y%m%d-%H%M%S")
report="$report_root/openconnect-managed-$timestamp.txt"
tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/vpnb-openconnect-acceptance.XXXXXX")
capture_pids=()
capture_files=()
canary_secret=""

mkdir -p "$report_root"

cleanup() {
  for pid in "${capture_pids[@]:-}"; do
    if kill -0 "$pid" >/dev/null 2>&1; then
      kill -INT "$pid" >/dev/null 2>&1 || true
      wait "$pid" >/dev/null 2>&1 || true
    fi
  done
  canary_secret=""
  rm -rf "$tmp_dir"
}
trap cleanup EXIT INT TERM

redact_stream() {
  sed -E \
    -e 's#(https?://)[^/@[:space:]]+@#\1[redacted]@#g' \
    -e 's#([Pp]assword|[Cc]ookie|[Tt]oken|[Ss]ecret|[Pp]in)[^[:space:]]*#\1=[redacted]#g' \
    -e 's#(Authorization: )[[:graph:]]+#\1[redacted]#Ig'
}

note() {
  print -r -- "$*"
  print -r -- "$*" >> "$report"
}

section() {
  print -r -- "" >> "$report"
  print -r -- "## $*" >> "$report"
  print -r -- "## $*"
}

run_report() {
  local title="$1"
  shift
  section "$title"
  print -r -- "\$ $*" >> "$report"
  set +e
  "$@" 2>&1 | redact_stream >> "$report"
  local status=${pipestatus[1]}
  set -e
  print -r -- "[exit $status]" >> "$report"
  return 0
}

pause() {
  local prompt="$1"
  print -r -- ""
  read -r "ignored?$prompt"
}

csv_to_array() {
  local raw="$1"
  local -a values=()
  local item
  for item in "${(@s:,:)raw}"; do
    item="${item#"${item%%[![:space:]]*}"}"
    item="${item%"${item##*[![:space:]]}"}"
    [[ -n "$item" ]] && values+=("$item")
  done
  print -rl -- "${values[@]}"
}

first_ipv4_for_name() {
  local name="$1"
  if [[ "$name" =~ '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' ]]; then
    print -r -- "$name"
    return 0
  fi
  dig +short A "$name" 2>/dev/null | awk '/^[0-9]+(\.[0-9]+){3}$/ { print; exit }'
}

route_probe() {
  local label="$1"
  local target="$2"
  [[ -n "$target" ]] || return 0
  run_report "Route selection: $label -> $target" route -n get "$target"
}

openconnect_pids() {
  pgrep -x openconnect 2>/dev/null || true
}

pick_utun() {
  ifconfig 2>/dev/null | awk -F: '/^utun[0-9]+:/ { print $1 }' | tail -n 1
}

wait_for_managed_tunnel() {
  local deadline=$((SECONDS + 60))
  local pids
  local utun
  while (( SECONDS < deadline )); do
    pids=("${(@f)$(openconnect_pids)}")
    utun=$(pick_utun)
    if (( ${#pids[@]} == 1 )) && [[ -n "$utun" ]]; then
      print -r -- "$pids[1] $utun"
      return 0
    fi
    sleep 1
  done
  return 1
}

start_capture() {
  local iface="$1"
  local label="$2"
  local pcap="$tmp_dir/$label.pcap"
  capture_files+=("$pcap")
  note "Starting tcpdump on $iface ($label)"
  sudo tcpdump -i "$iface" -n -s 0 -w "$pcap" '(tcp or udp or icmp)' >/dev/null 2>>"$report" &
  capture_pids+=("$!")
}

stop_captures() {
  local pid
  for pid in "${capture_pids[@]:-}"; do
    if kill -0 "$pid" >/dev/null 2>&1; then
      kill -INT "$pid" >/dev/null 2>&1 || true
      wait "$pid" >/dev/null 2>&1 || true
    fi
  done
  capture_pids=()
}

summarize_captures() {
  local pcap
  section "Packet-capture evidence"
  for pcap in "${capture_files[@]:-}"; do
    if [[ -f "$pcap" ]]; then
      local count
      count=$(tcpdump -nn -r "$pcap" 2>/dev/null | wc -l | tr -d ' ')
      print -r -- "$(basename "$pcap"): $count packets" >> "$report"
      print -r -- "$(basename "$pcap"): $count packets"
    fi
  done
}

contains_canary_in_tree() {
  local target="$1"
  [[ -e "$target" ]] || return 1
  /usr/bin/perl -MFile::Find -0777 -e '
    my $needle = <STDIN>;
    chomp $needle;
    exit 1 unless length $needle;
    my $found = 0;
    find({
      wanted => sub {
        return if $found;
        return unless -f $_;
        return if -l _;
        return if -s _ > 20_000_000;
        return unless open my $fh, "<", $_;
        local $/;
        my $data = <$fh>;
        close $fh;
        $found = 1 if defined($data) && index($data, $needle) >= 0;
      },
      no_chdir => 1
    }, @ARGV);
    exit($found ? 0 : 1);
  ' "$target" <<< "$canary_secret" >/dev/null 2>&1
}

record_canary_scan() {
  local title="$1"
  local sink="$2"
  local found="no"
  if contains_canary_in_tree "$sink"; then
    found="YES"
  fi
  print -r -- "$title: $found" >> "$report"
  print -r -- "$title: $found"
}

scan_canary_sinks() {
  section "Disposable canary leak scan"
  local pids=("${(@f)$(openconnect_pids)}")
  local pid
  for pid in "${pids[@]:-}"; do
    local argv
    argv=$(ps -eww -p "$pid" 2>/dev/null || true)
    if [[ "$argv" == *"$canary_secret"* ]]; then
      print -r -- "openconnect argv for pid $pid: YES" >> "$report"
      print -r -- "openconnect argv for pid $pid: YES"
    else
      print -r -- "openconnect argv for pid $pid: no" >> "$report"
      print -r -- "openconnect argv for pid $pid: no"
    fi
  done

  local defaults_dump
  defaults_dump=$(defaults read com.geiserx.vpn-bypass 2>/dev/null || true)
  if [[ "$defaults_dump" == *"$canary_secret"* ]]; then
    print -r -- "UserDefaults: YES" >> "$report"
    print -r -- "UserDefaults: YES"
  else
    print -r -- "UserDefaults: no" >> "$report"
    print -r -- "UserDefaults: no"
  fi

  record_canary_scan "Application Support" "$HOME/Library/Application Support/VPNBypass"
  record_canary_scan "App/helper logs" "$HOME/Library/Logs/VPNBypass"
  record_canary_scan "Managed session journal" "/var/run/vpn-bypass-openconnect"
  record_canary_scan "Installed runtime tree" "/Library/PrivilegedHelperTools/com.geiserx.vpnbypass.openconnect-runtime"
}

note "OpenConnect managed VPN live acceptance"
note "Report: $report"
note "Repository: $repo_root"
note "Started: $(date)"
note ""
note "This harness is password-free for the real VPN account. Configure the real profile/password in the app UI first."
note "For the optional leak scan, temporarily save a disposable canary in the UI and restore the real password before continuing."

section "Pre-connect baseline"
physical_if=$(route -n get default 2>/dev/null | awk '/interface:/ { print $2; exit }')
physical_gw=$(route -n get default 2>/dev/null | awk '/gateway:/ { print $2; exit }')
note "Physical interface: ${physical_if:-unknown}"
note "Physical gateway: ${physical_gw:-unknown}"
run_report "Default route before connect" route -n get default
run_report "Network summary" system_profiler SPNetworkDataType
run_report "Scoped DNS before connect" scutil --dns
run_report "Cisco CLI state" /bin/zsh -lc 'if command -v vpn >/dev/null 2>&1; then vpn state; elif [[ -x "/opt/cisco/secureclient/bin/vpn" ]]; then "/opt/cisco/secureclient/bin/vpn" state; elif [[ -x "/opt/cisco/anyconnect/bin/vpn" ]]; then "/opt/cisco/anyconnect/bin/vpn" state; else print "Cisco CLI not found"; fi'

print -r -- ""
read -r "vpn_server_raw?VPN server IPs or hostnames to prove stay on physical path (comma-separated, optional): "
read -r "direct_probe_raw?Direct CIDR probe IPs, e.g. 172.16.0.10,22.50.3.112 (comma-separated, optional): "
read -r "suffix_probe_raw?Direct suffix probe hostnames, e.g. internal.example.test (comma-separated, optional): "
read -r "default_probe_url?Default-path HTTPS URL to prove non-Direct traffic uses tunnel (optional): "
read -r "direct_url_raw?Known-open Direct HTTPS URLs (comma-separated, optional): "
read -r "vpn_url_raw?Known-open VPN HTTPS URLs (comma-separated, optional): "

pause "Press Enter after you click Connect in VPN Bypass and the UI begins connecting..."

section "Managed tunnel readiness"
if managed_info=$(wait_for_managed_tunnel); then
  managed_pid=${managed_info%% *}
  managed_utun=${managed_info##* }
  tunnel_ipv4=$(ifconfig "$managed_utun" 2>/dev/null | awk '/inet / { print $2; exit }')
  note "OpenConnect PID: $managed_pid"
  note "Tunnel interface: $managed_utun"
  note "Tunnel IPv4: ${tunnel_ipv4:-unknown}"
  run_report "Managed process identity" ps -eww -p "$managed_pid"
  run_report "Tunnel interface details" ifconfig "$managed_utun"
  run_report "Default route after connect" route -n get default
else
  note "FAILED: exactly one openconnect process and one utun were not visible within 60 seconds."
  note "Stop here, inspect the app/helper logs, and rerun this harness."
  exit 1
fi

section "Route-selection evidence"
for item in "${(@f)$(csv_to_array "$vpn_server_raw")}"; do
  target=$(first_ipv4_for_name "$item")
  route_probe "VPN server" "${target:-$item}"
done
for item in "${(@f)$(csv_to_array "$direct_probe_raw")}"; do
  route_probe "Direct CIDR probe" "$item"
done
for host in "${(@f)$(csv_to_array "$suffix_probe_raw")}"; do
  ipv4=$(first_ipv4_for_name "$host")
  if [[ -n "$ipv4" ]]; then
    note "Suffix $host resolved to $ipv4"
    route_probe "Direct suffix IPv4" "$ipv4"
  else
    note "Suffix $host did not return an IPv4 answer"
  fi
done
if [[ -n "$default_probe_url" ]]; then
  default_host=$(print -r -- "$default_probe_url" | sed -E 's#^[a-zA-Z][a-zA-Z0-9+.-]*://##; s#/.*$##; s#:.*$##')
  default_ipv4=$(first_ipv4_for_name "$default_host")
  route_probe "Default-path probe" "${default_ipv4:-$default_host}"
fi

run_report "Scoped DNS after connect" scutil --dns

section "End-to-end reachability"
for url in "${(@f)$(csv_to_array "$direct_url_raw")}"; do
  run_report "Direct HTTPS reachability: $url" curl -fsSIL --max-time 10 "$url"
done
for url in "${(@f)$(csv_to_array "$vpn_url_raw")}"; do
  run_report "VPN HTTPS reachability: $url" curl -fsSIL --max-time 10 "$url"
done
if [[ -n "$default_probe_url" ]]; then
  run_report "Default HTTPS reachability: $default_probe_url" curl -fsSIL --max-time 10 "$default_probe_url"
fi

section "Paired packet capture"
if [[ -n "${physical_if:-}" && -n "${managed_utun:-}" ]]; then
  note "sudo may ask for the Mac administrator password to run tcpdump."
  start_capture "$physical_if" "physical-$physical_if"
  start_capture "$managed_utun" "tunnel-$managed_utun"
  sleep 2
  for url in "${(@f)$(csv_to_array "$direct_url_raw")}"; do
    curl -fsSIL --max-time 5 "$url" >/dev/null 2>&1 || true
  done
  for url in "${(@f)$(csv_to_array "$vpn_url_raw")}"; do
    curl -fsSIL --max-time 5 "$url" >/dev/null 2>&1 || true
  done
  [[ -n "$default_probe_url" ]] && curl -fsSIL --max-time 5 "$default_probe_url" >/dev/null 2>&1 || true
  sleep 5
  stop_captures
  summarize_captures
else
  note "Skipping packet capture because a required interface was not detected."
fi

print -r -- ""
read -r "run_canary?Run disposable invalid-password leak scan now? Type YES to run: "
if [[ "$run_canary" == "YES" ]]; then
  note "Disposable canary leak scan requested."
  print -r -- "In VPN Bypass UI, replace the saved OpenConnect password with a disposable canary."
  print -r -- "Then paste the same disposable canary here. Input is hidden and will be cleared on exit."
  read -rs "canary_secret?Disposable canary: "
  print -r -- ""
  if [[ -z "$canary_secret" ]]; then
    note "No canary entered; skipping leak scan."
  else
    pause "Press Enter after the UI has attempted exactly one Connect with the disposable canary and shows authentication failure..."
    scan_canary_sinks
    canary_secret=""
    note "Restore the real VPN password in the UI before continuing."
    pause "Press Enter only after restoring the real password and completing one explicit successful Connect..."
  fi
else
  note "Disposable canary leak scan skipped by operator."
fi

section "Manual acceptance checklist"
note "- Cisco connected first, then VPN Bypass Connect disconnects Cisco and starts one OpenConnect process."
note "- CSTP, assigned IPv4, utun, default route, and HTTPS readiness are present; DTLS is optional."
note "- VPN server IPs stay on the physical interface."
note "- Configured Direct CIDRs, including 172.16.0.0/12 and 22.50.0.0/16 when present, use the physical interface."
note "- Non-Direct probes use the tunnel."
note "- Root suffix, nested subdomain, and CNAME-to-outside targets receive host routes before DNS response release."
note "- Matching AAAA returns no data for IPv4-only suffix Direct rules."
note "- Wi-Fi switch, sleep/wake, killed OpenConnect, and temporary server failure converge to one healthy process."
note "- Manual disconnect suppresses reconnect until explicit Connect or next app launch."
note "- Quit/force-kill/helper-restart cleanup removes only owned routes/resolvers and preserves borrowed state."
note "- Tampered runtime and changed TLS pin fail closed."
note "- Logout/login auto-connect completes within 60 seconds of network availability."

section "Final system snapshot"
run_report "OpenConnect/tcpdump process check" /bin/zsh -lc "pgrep -fl 'openconnect|tcpdump' || true"
run_report "Helper launchd status" launchctl print system/com.geiserx.vpnbypass.helper
run_report "Final scoped DNS" scutil --dns
run_report "Final IPv4 routing table" netstat -rn -f inet

note ""
note "Acceptance report saved at: $report"
note "Review the report before sharing; it is designed to be redacted, but live network names may still be environment-specific."
