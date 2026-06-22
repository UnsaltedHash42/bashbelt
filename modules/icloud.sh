#!/bin/bash
# Module: icloud
MODULE_NAME="icloud"
MODULE_DESCRIPTION="iCloud accounts, Find My Mac, iCloud Drive, iCloud Keychain"
MODULE_MITRE_TECHNIQUES="T1082,T1552.001"

module_run() {
    local mod="$MODULE_NAME"

    # --- iCloud account ---
    if [ -f "$HOME/Library/Preferences/MobileMeAccounts.plist" ]; then
        local account_info
        account_info=$(defaults read MobileMeAccounts 2>/dev/null | grep -E "AccountID|DisplayName|LoggedIn" | sed 's/^[[:space:]]*//' | tr '\n' '; ')
        [ -n "$account_info" ] && emit_finding "$mod" "info" "iCloud account configured" "$account_info" "T1082"
    else
        emit_info "$mod" "No iCloud account found"
    fi

    # --- Find My Mac ---
    local fmm
    fmm=$(defaults read /Library/Preferences/com.apple.FindMyMac.plist FMMEnabled 2>/dev/null)
    if [ "$fmm" = "1" ]; then
        emit_finding "$mod" "info" "Find My Mac: ENABLED" "Device can be remotely located/wiped" "T1082"
    else
        emit_finding "$mod" "low" "Find My Mac: disabled or unknown" "" "T1082"
    fi

    # --- iCloud Drive ---
    local icloud_docs="$HOME/Library/Mobile Documents/com~apple~CloudDocs"
    if [ -d "$icloud_docs" ]; then
        local icloud_size
        icloud_size=$(du -sh "$icloud_docs" 2>/dev/null | awk '{print $1}')
        emit_finding "$mod" "info" "iCloud Drive active (local cache: $icloud_size)" "" "T1005"
    fi

    # --- iCloud Keychain ---
    local icloud_kc
    icloud_kc=$(security list-keychains 2>/dev/null | grep -i icloud)
    if [ -n "$icloud_kc" ]; then
        emit_finding "$mod" "info" "iCloud Keychain active" "" "T1555.001"
    fi

    return 0
}
