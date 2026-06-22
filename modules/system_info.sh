#!/bin/bash
# Module: system_info
MODULE_NAME="system_info"
MODULE_DESCRIPTION="System information, hardware, network interfaces, screen lock"
MODULE_MITRE_TECHNIQUES="T1082,T1016,T1033"

module_run() {
    local mod="$MODULE_NAME"

    # Hostname
    emit_finding "$mod" "info" "Hostname: $(hostname)" "" "T1082"

    # macOS Version
    local osver
    osver=$(sw_vers -productVersion 2>/dev/null || echo "unknown")
    emit_finding "$mod" "info" "macOS Version: $osver" "" "T1082"

    # Build number
    local buildnum
    buildnum=$(sw_vers -buildVersion 2>/dev/null)
    [ -n "$buildnum" ] && emit_info "$mod" "Build: $buildnum"

    # Kernel
    emit_finding "$mod" "info" "Kernel: $(uname -r)" "" "T1082"

    # Hardware Model
    local hw_model
    hw_model=$(sysctl -n hw.model 2>/dev/null)
    emit_finding "$mod" "info" "Hardware Model: $hw_model" "" "T1082"

    # VM detection
    if [ "${hw_model%%Mac*}" = "$hw_model" ] 2>/dev/null; then
        emit_finding "$mod" "medium" "Host appears to be a VM" "Hardware model: $hw_model" "T1082"
    fi

    # Architecture
    emit_info "$mod" "Architecture: $(uname -m)"

    # Last Boot Time
    local boot_time
    boot_time=$(sysctl -n kern.boottime 2>/dev/null | awk '{print $4}' | tr -d ',')
    if [ -n "$boot_time" ]; then
        local boot_str
        boot_str=$(date -r "$boot_time" '+%Y-%m-%d %H:%M:%S' 2>/dev/null)
        emit_finding "$mod" "info" "Last Boot: $boot_str" "" "T1082"
    fi

    # Idle Time
    local idle_time
    idle_time=$(/usr/sbin/ioreg -c IOHIDSystem 2>/dev/null | awk '/HIDIdleTime/ {print int($NF/1000000000); exit}')
    [ -n "$idle_time" ] && emit_info "$mod" "Idle Time: ${idle_time}s"

    # Current user
    emit_finding "$mod" "info" "Current User: $(whoami)" "" "T1033"

    # Internal IP Addresses
    local ips
    ips=$(ifconfig 2>/dev/null | awk '/inet /{print $2}' | grep -v "127.0.0.1" | tr '\n' ', ' | sed 's/,$//')
    [ -n "$ips" ] && emit_finding "$mod" "info" "Internal IPs: $ips" "" "T1016"

    # Wi-Fi SSID
    local wifi_ssid
    wifi_ssid=$(networksetup -getairportnetwork en0 2>/dev/null | awk -F': ' '{print $2}')
    if [ -n "$wifi_ssid" ]; then
        emit_finding "$mod" "info" "Wi-Fi SSID: $wifi_ssid" "" "T1016"
    fi

    # Screen lock
    local screen_locked="no"
    if ioreg -n Root -d1 -a 2>/dev/null | grep -q "CGSSessionScreenIsLocked"; then
        screen_locked="yes"
    fi
    emit_finding "$mod" "info" "Screen Locked: $screen_locked" "" "T1082"

    # AD binding
    local od_nodes
    od_nodes=$(dscl localhost -list /Active\ Directory 2>/dev/null)
    if [ -n "$od_nodes" ]; then
        emit_finding "$mod" "medium" "Host joined to Active Directory" "$od_nodes" "T1082"
    elif [ -e "/Applications/NoMAD.app" ]; then
        emit_finding "$mod" "low" "NoMAD found — likely AD-authenticated" "" "T1082"
    fi

    # Environment variables of interest
    local env_info
    env_info=$(printenv | grep -E '(__CFBundleIdentifier|XPC_SERVICE_NAME|PACKAGE_PATH)' | tr '\n' '; ')
    [ -n "$env_info" ] && emit_info "$mod" "Relevant env vars: $env_info"

    return 0
}
