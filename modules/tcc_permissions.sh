#!/bin/bash
# Module: tcc_permissions
MODULE_NAME="tcc_permissions"
MODULE_DESCRIPTION="TCC permissions, Full Disk Access, accessibility grants"
MODULE_MITRE_TECHNIQUES="T1069,T1082"

module_run() {
    local mod="$MODULE_NAME"

    # --- Full Disk Access check ---
    local username
    username=$(whoami)
    local p1=0
    local query_results
    query_results=$(mdfind "kMDItemDisplayName == 'TCC.db'" 2>/dev/null)
    while IFS= read -r path; do
        if [ "$path" = "/Users/$username/Library/Application Support/com.apple.TCC/TCC.db" ]; then
            p1=$((p1 + 1))
        fi
    done <<< "$query_results"

    if [ $p1 -gt 0 ]; then
        emit_finding "$mod" "info" "Current app context HAS Full Disk Access" "" "T1082"
    else
        emit_finding "$mod" "low" "Current app context does NOT have Full Disk Access" "" "T1082"
    fi

    # --- User TCC database ---
    local user_tcc="$HOME/Library/Application Support/com.apple.TCC/TCC.db"
    if [ -f "$user_tcc" ]; then
        local temp_db="/tmp/bashbelt_tcc_$$"
        if cat "$user_tcc" > "$temp_db" 2>/dev/null; then
            # Query for all granted permissions
            local granted
            granted=$(sqlite3 "$temp_db" "SELECT service, client FROM access WHERE allowed=1 ORDER BY service;" 2>/dev/null)
            if [ -n "$granted" ]; then
                local grant_count
                grant_count=$(echo "$granted" | wc -l | tr -d ' ')
                emit_finding "$mod" "info" "User TCC grants ($grant_count)" "" "T1069"

                # Highlight sensitive permissions
                echo "$granted" | while IFS='|' read -r service client; do
                    case "$service" in
                        kTCCServiceScreenCapture)
                            emit_finding "$mod" "medium" "Screen Capture granted to: $client" "" "T1069" ;;
                        kTCCServiceAccessibility)
                            emit_finding "$mod" "medium" "Accessibility granted to: $client" "" "T1069" ;;
                        kTCCServiceSystemPolicyAllFiles)
                            emit_finding "$mod" "medium" "Full Disk Access granted to: $client" "" "T1069" ;;
                        kTCCServiceCamera)
                            emit_finding "$mod" "low" "Camera access granted to: $client" "" "T1069" ;;
                        kTCCServiceMicrophone)
                            emit_finding "$mod" "low" "Microphone access granted to: $client" "" "T1069" ;;
                        kTCCServicePostEvent)
                            emit_finding "$mod" "medium" "Input monitoring granted to: $client" "" "T1069" ;;
                    esac
                done
            fi
            rm -f "$temp_db"
        else
            emit_error "$mod" "Cannot read user TCC database"
        fi
    else
        emit_info "$mod" "User TCC database not found (limited permissions info)"
    fi

    # --- System TCC (requires root, just note presence) ---
    local sys_tcc="/Library/Application Support/com.apple.TCC/TCC.db"
    if [ -f "$sys_tcc" ]; then
        if [ -r "$sys_tcc" ]; then
            local sys_grants
            sys_grants=$(sqlite3 "$sys_tcc" "SELECT service, client FROM access WHERE allowed=1;" 2>/dev/null | wc -l | tr -d ' ')
            [ "$sys_grants" -gt 0 ] && emit_finding "$mod" "info" "System TCC grants: $sys_grants entries (readable)" "" "T1069"
        else
            emit_info "$mod" "System TCC database exists but not readable (need root)"
        fi
    fi

    return 0
}
