#!/bin/bash
# Module: user_activity
MODULE_NAME="user_activity"
MODULE_DESCRIPTION="Recent documents, Airdrop, Bluetooth devices, clipboard"
MODULE_MITRE_TECHNIQUES="T1119,T1005,T1074"

module_run() {
    local mod="$MODULE_NAME"

    # --- Recent places/folders ---
    local recent_places
    recent_places=$(defaults read -g NSNavRecentPlaces 2>/dev/null | grep -v "(" | grep -v ")" | sed 's/^[[:space:]]*//' | grep -v "^$" | head -10)
    if [ -n "$recent_places" ]; then
        emit_finding "$mod" "info" "Recent Finder locations" "$recent_places" "T1005"
    fi

    # --- Recent move/copy destinations ---
    local recent_copy
    recent_copy=$(defaults read com.apple.finder RecentMoveAndCopyDestinations 2>/dev/null | grep -v "(" | grep -v ")" | sed 's/^[[:space:]]*//' | grep -v "^$" | head -10)
    [ -n "$recent_copy" ] && emit_finding "$mod" "info" "Recent copy/move destinations" "$recent_copy" "T1005"

    # --- Clipboard contents ---
    local clipboard
    clipboard=$(pbpaste 2>/dev/null | head -c 500)
    if [ -n "$clipboard" ]; then
        local clip_len=${#clipboard}
        emit_finding "$mod" "low" "Clipboard contents ($clip_len chars)" "$clipboard" "T1119"
    fi

    # --- Alfred clipboard history ---
    local alfred_db="$HOME/Library/Application Support/Alfred/Databases/clipboard.alfdb"
    if [ -f "$alfred_db" ]; then
        local temp_db="/tmp/bashbelt_alfred_$$"
        if cat "$alfred_db" > "$temp_db" 2>/dev/null; then
            local alfred_count
            alfred_count=$(sqlite3 "$temp_db" "SELECT COUNT(*) FROM clipboard;" 2>/dev/null)
            [ -n "$alfred_count" ] && emit_finding "$mod" "low" "Alfred clipboard history: $alfred_count entries" "" "T1119"
            rm -f "$temp_db"
        fi
    fi

    # --- Airdrop ---
    local airdrop_mode
    airdrop_mode=$(defaults read com.apple.sharingd DiscoverableMode 2>/dev/null)
    case "$airdrop_mode" in
        "Everyone")
            emit_finding "$mod" "medium" "Airdrop set to: Everyone" "Discoverable by any nearby Apple device" "T1005" ;;
        "Contacts Only")
            emit_finding "$mod" "info" "Airdrop: Contacts Only" "" "T1005" ;;
        *)
            emit_info "$mod" "Airdrop: off or unknown" ;;
    esac

    # --- Bluetooth paired devices ---
    local bt_devices
    bt_devices=$(system_profiler SPBluetoothDataType 2>/dev/null | grep -A2 "Name:" | grep "Name:" | sed 's/.*Name: //' | tr '\n' ', ' | sed 's/,$//')
    [ -n "$bt_devices" ] && emit_finding "$mod" "info" "Bluetooth paired devices" "$bt_devices" "T1005"

    # --- TextEdit unsaved docs ---
    local autosave_dir="$HOME/Library/Containers/com.apple.TextEdit/Data/Library/Autosave Information"
    if [ -d "$autosave_dir" ]; then
        local unsaved_count
        unsaved_count=$(find "$autosave_dir" -type f 2>/dev/null | wc -l | tr -d ' ')
        [ "$unsaved_count" -gt 0 ] && emit_finding "$mod" "low" "Unsaved TextEdit documents: $unsaved_count" "" "T1005"
    fi

    # --- Stickies ---
    local stickies_dir="$HOME/Library/Containers/com.apple.Stickies/Data/Library/Stickies"
    if [ -d "$stickies_dir" ]; then
        local stickies_count
        stickies_count=$(find "$stickies_dir" -name "*.rtfd" -type d 2>/dev/null | wc -l | tr -d ' ')
        [ "$stickies_count" -gt 0 ] && emit_finding "$mod" "low" "Stickies notes: $stickies_count" "" "T1005"
    fi

    return 0
}
