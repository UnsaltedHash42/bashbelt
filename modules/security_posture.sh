#!/bin/bash
# Module: security_posture
MODULE_NAME="security_posture"
MODULE_DESCRIPTION="Gatekeeper, XProtect, FileVault, firewall, remote access status"
MODULE_MITRE_TECHNIQUES="T1518,T1082,T1562.001"

module_run() {
    local mod="$MODULE_NAME"

    # --- SIP Status ---
    local sip_status
    sip_status=$(csrutil status 2>/dev/null)
    if echo "$sip_status" | grep -q "enabled"; then
        emit_finding "$mod" "info" "SIP: enabled" "" "T1082"
    else
        emit_finding "$mod" "critical" "SIP is DISABLED" "System Integrity Protection is not active — rootkit risk" "T1562.001"
    fi

    # --- Gatekeeper ---
    local gk_status
    gk_status=$(spctl --status 2>/dev/null)
    if echo "$gk_status" | grep -q "enabled"; then
        emit_finding "$mod" "info" "Gatekeeper: enabled" "" "T1518"
    else
        emit_finding "$mod" "high" "Gatekeeper is DISABLED" "Unsigned apps can run without warning" "T1562.001"
    fi

    # --- FileVault ---
    local fv_status
    fv_status=$(fdesetup status 2>/dev/null)
    if echo "$fv_status" | grep -q "On"; then
        emit_finding "$mod" "info" "FileVault: ON (disk encrypted)" "" "T1082"
    else
        emit_finding "$mod" "high" "FileVault is OFF" "Disk is NOT encrypted — data at risk if device stolen" "T1082"
    fi

    # --- Application Firewall ---
    local fw_status
    fw_status=$(/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>/dev/null)
    if echo "$fw_status" | grep -q "enabled"; then
        emit_finding "$mod" "info" "Application Firewall: enabled" "" "T1518"

        # Stealth mode
        local stealth
        stealth=$(/usr/libexec/ApplicationFirewall/socketfilterfw --getstealthmode 2>/dev/null)
        if echo "$stealth" | grep -q "enabled"; then
            emit_info "$mod" "Stealth mode: enabled"
        else
            emit_finding "$mod" "low" "Firewall stealth mode disabled" "" "T1518"
        fi
    else
        emit_finding "$mod" "medium" "Application Firewall is DISABLED" "" "T1562.001"
    fi

    # --- Remote Login (SSH) ---
    # systemsetup requires admin; use launchctl instead
    if launchctl list 2>/dev/null | grep -q "com.openssh.sshd"; then
        emit_finding "$mod" "medium" "Remote Login (SSH) is ON" "" "T1082"
    else
        emit_info "$mod" "Remote Login (SSH): off"
    fi

    # --- Remote Management (ARD/VNC) ---
    local ard_running
    if pgrep -x "ARDAgent" > /dev/null 2>&1; then
        emit_finding "$mod" "medium" "Apple Remote Desktop agent is running" "" "T1082"
    fi

    # Screen Sharing
    if launchctl list 2>/dev/null | grep -q "com.apple.screensharing"; then
        emit_finding "$mod" "medium" "Screen Sharing service is loaded" "" "T1082"
    fi

    # --- XProtect version ---
    local xprotect_ver
    xprotect_ver=$(system_profiler SPInstallHistoryDataType 2>/dev/null | grep -A2 "XProtect" | grep "Version" | tail -1 | awk '{print $2}')
    if [ -n "$xprotect_ver" ]; then
        emit_finding "$mod" "info" "XProtect version: $xprotect_ver" "" "T1518"
    fi

    # --- MRT (Malware Removal Tool) ---
    if [ -f "/Library/Apple/System/Library/CoreServices/MRT.app/Contents/Info.plist" ]; then
        local mrt_ver
        mrt_ver=$(defaults read "/Library/Apple/System/Library/CoreServices/MRT.app/Contents/Info.plist" CFBundleShortVersionString 2>/dev/null)
        [ -n "$mrt_ver" ] && emit_info "$mod" "MRT version: $mrt_ver"
    fi

    # --- Automatic updates ---
    local auto_update
    auto_update=$(defaults read /Library/Preferences/com.apple.SoftwareUpdate AutomaticCheckEnabled 2>/dev/null)
    if [ "$auto_update" = "0" ]; then
        emit_finding "$mod" "medium" "Automatic software updates disabled" "" "T1562.001"
    fi

    return 0
}
