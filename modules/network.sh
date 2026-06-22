#!/bin/bash
# Module: network
MODULE_NAME="network"
MODULE_DESCRIPTION="Active connections, listening ports, DNS, VPN profiles, network shares"
MODULE_MITRE_TECHNIQUES="T1049,T1016,T1046,T1135"

module_run() {
    local mod="$MODULE_NAME"

    # --- Listening ports ---
    local listeners
    listeners=$(lsof -i -P -n 2>/dev/null | grep LISTEN | awk '{print $1, $9}' | sort -u)
    if [ -n "$listeners" ]; then
        local listen_count
        listen_count=$(echo "$listeners" | wc -l | tr -d ' ')
        emit_finding "$mod" "info" "Listening services ($listen_count)" "$listeners" "T1046"
    fi

    # --- Established connections ---
    local established
    established=$(lsof -i -P -n 2>/dev/null | grep ESTABLISHED | awk '{print $1, $9}' | sort -u | head -30)
    if [ -n "$established" ]; then
        local est_count
        est_count=$(echo "$established" | wc -l | tr -d ' ')
        emit_finding "$mod" "info" "Established connections ($est_count)" "$established" "T1049"
    fi

    # --- Network interfaces ---
    local interfaces
    interfaces=$(networksetup -listallnetworkservices 2>/dev/null | tail -n +2 | tr '\n' ', ' | sed 's/,$//')
    [ -n "$interfaces" ] && emit_info "$mod" "Network services: $interfaces"

    # --- DNS configuration ---
    local dns_servers
    dns_servers=$(scutil --dns 2>/dev/null | grep "nameserver\[" | awk '{print $3}' | sort -u | tr '\n' ', ' | sed 's/,$//')
    [ -n "$dns_servers" ] && emit_finding "$mod" "info" "DNS servers: $dns_servers" "" "T1016"

    # --- Search domains ---
    local search_domains
    search_domains=$(scutil --dns 2>/dev/null | grep "search domain" | awk '{print $NF}' | sort -u | tr '\n' ', ' | sed 's/,$//')
    [ -n "$search_domains" ] && emit_finding "$mod" "info" "Search domains: $search_domains" "" "T1016"

    # --- VPN profiles ---
    local vpn_configs
    vpn_configs=$(find /Library/Preferences/SystemConfiguration -name "*.plist" -exec grep -l "VPN" {} \; 2>/dev/null)
    if [ -n "$vpn_configs" ]; then
        emit_finding "$mod" "medium" "VPN configuration files found" "$vpn_configs" "T1016"
    fi

    # Network extensions (modern VPN/proxy)
    local net_ext
    net_ext=$(defaults read /Library/Preferences/com.apple.networkextension 2>/dev/null | grep -E "appName|bundleID" | head -10)
    [ -n "$net_ext" ] && emit_finding "$mod" "info" "Network extensions" "$net_ext" "T1016"

    # --- Proxy settings ---
    local proxy_info
    proxy_info=$(networksetup -getwebproxy "Wi-Fi" 2>/dev/null | grep -v "No")
    if echo "$proxy_info" | grep -q "Enabled: Yes" 2>/dev/null; then
        emit_finding "$mod" "medium" "Web proxy enabled on Wi-Fi" "$proxy_info" "T1016"
    fi

    # --- Network shares (SMB) ---
    local smb_shares
    smb_shares=$(smbutil statshares -a 2>/dev/null | grep -v "^$" | head -10)
    [ -n "$smb_shares" ] && emit_finding "$mod" "info" "Active SMB shares" "$smb_shares" "T1135"

    # --- Mounted network volumes ---
    local net_mounts
    net_mounts=$(mount 2>/dev/null | grep -E "smbfs|nfs|afpfs" | awk '{print $1, $3}')
    [ -n "$net_mounts" ] && emit_finding "$mod" "info" "Network mounts" "$net_mounts" "T1135"

    # --- Routing table (default gw) ---
    local default_gw
    default_gw=$(netstat -rn 2>/dev/null | grep "^default" | head -1 | awk '{print $2}')
    [ -n "$default_gw" ] && emit_info "$mod" "Default gateway: $default_gw"

    # --- ARP table (neighbor discovery) ---
    local arp_count
    arp_count=$(arp -a 2>/dev/null | wc -l | tr -d ' ')
    [ "$arp_count" -gt 0 ] && emit_info "$mod" "ARP entries: $arp_count hosts on local network"

    return 0
}
