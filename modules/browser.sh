#!/bin/bash
# Module: browser
MODULE_NAME="browser"
MODULE_DESCRIPTION="Browser history, bookmarks, saved logins (Safari, Chrome, Firefox)"
MODULE_MITRE_TECHNIQUES="T1217,T1539,T1552.001"

module_run() {
    local mod="$MODULE_NAME"

    # --- Quarantine Events (download history) ---
    local quarantine_db="$HOME/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2"
    if [ -f "$quarantine_db" ]; then
        local q_count
        q_count=$(sqlite3 "$quarantine_db" "SELECT COUNT(*) FROM LSQuarantineEvent WHERE LSQuarantineDataURLString IS NOT NULL;" 2>/dev/null)
        [ -n "$q_count" ] && [ "$q_count" -gt 0 ] && emit_finding "$mod" "info" "Quarantine history: $q_count download events" "" "T1217"
    fi

    # --- Safari History ---
    local safari_db="$HOME/Library/Safari/History.db"
    if [ -f "$safari_db" ]; then
        local temp_db="/tmp/bashbelt_safari_$$"
        if cat "$safari_db" > "$temp_db" 2>/dev/null; then
            local safari_count
            safari_count=$(sqlite3 "$temp_db" "SELECT COUNT(*) FROM history_items;" 2>/dev/null)
            emit_finding "$mod" "info" "Safari history: $safari_count URLs" "" "T1217"

            # Recent 10 URLs
            local recent
            recent=$(sqlite3 "$temp_db" "SELECT url FROM history_items ORDER BY visit_count DESC LIMIT 10;" 2>/dev/null | tr '\n' '; ')
            [ -n "$recent" ] && emit_finding "$mod" "low" "Safari top visited" "$recent" "T1217"
            rm -f "$temp_db"
        fi
    fi

    # --- Chrome History ---
    local chrome_dir="$HOME/Library/Application Support/Google/Chrome"
    if [ -d "$chrome_dir" ]; then
        local profile
        for profile in "$chrome_dir"/Default "$chrome_dir"/Profile*; do
            [ -d "$profile" ] || continue
            local history_db="$profile/History"
            [ -f "$history_db" ] || continue

            local temp_db="/tmp/bashbelt_chrome_hist_$$"
            if cat "$history_db" > "$temp_db" 2>/dev/null; then
                local chrome_count
                chrome_count=$(sqlite3 "$temp_db" "SELECT COUNT(*) FROM urls;" 2>/dev/null)
                local pname
                pname=$(basename "$profile")
                emit_finding "$mod" "info" "Chrome ($pname): $chrome_count URLs" "" "T1217"
                rm -f "$temp_db"
            fi
        done

        # Chrome saved logins (usernames only — passwords encrypted)
        local login_data="$chrome_dir/Default/Login Data"
        if [ -f "$login_data" ]; then
            local temp_login="/tmp/bashbelt_chrome_login_$$"
            if cat "$login_data" > "$temp_login" 2>/dev/null; then
                local login_count
                login_count=$(sqlite3 "$temp_login" "SELECT COUNT(*) FROM logins WHERE username_value != '';" 2>/dev/null)
                if [ -n "$login_count" ] && [ "$login_count" -gt 0 ]; then
                    local top_logins
                    top_logins=$(sqlite3 "$temp_login" "SELECT origin_url, username_value FROM logins WHERE username_value != '' LIMIT 10;" 2>/dev/null | tr '\n' '; ')
                    emit_finding "$mod" "high" "Chrome saved logins ($login_count)" "$top_logins" "T1552.001"
                fi
                rm -f "$temp_login"
            fi
        fi

        # Chrome bookmarks
        local bookmarks="$chrome_dir/Default/Bookmarks"
        if [ -f "$bookmarks" ]; then
            local bm_count
            bm_count=$(grep -c '"type": "url"' "$bookmarks" 2>/dev/null)
            [ "$bm_count" -gt 0 ] && emit_finding "$mod" "info" "Chrome bookmarks: $bm_count" "" "T1217"
        fi
    fi

    # --- Firefox History ---
    local firefox_dir="$HOME/Library/Application Support/Firefox/Profiles"
    if [ -d "$firefox_dir" ]; then
        local profile
        for profile in "$firefox_dir"/*; do
            [ -d "$profile" ] || continue
            local places_db="$profile/places.sqlite"
            [ -f "$places_db" ] || continue

            local temp_db="/tmp/bashbelt_ff_hist_$$"
            if cat "$places_db" > "$temp_db" 2>/dev/null; then
                local ff_count
                ff_count=$(sqlite3 "$temp_db" "SELECT COUNT(*) FROM moz_places;" 2>/dev/null)
                local pname
                pname=$(basename "$profile")
                emit_finding "$mod" "info" "Firefox ($pname): $ff_count URLs" "" "T1217"
                rm -f "$temp_db"
            fi
        done
    fi

    # --- Cookies (Slack extracted separately, just count Chrome cookies) ---
    local cookies_db="$chrome_dir/Default/Cookies"
    if [ -f "$cookies_db" ]; then
        local temp_cookies="/tmp/bashbelt_cookies_$$"
        if cat "$cookies_db" > "$temp_cookies" 2>/dev/null; then
            local cookie_count
            cookie_count=$(sqlite3 "$temp_cookies" "SELECT COUNT(*) FROM cookies;" 2>/dev/null)
            [ -n "$cookie_count" ] && emit_finding "$mod" "low" "Chrome cookies: $cookie_count" "" "T1539"
            rm -f "$temp_cookies"
        fi
    fi

    return 0
}
