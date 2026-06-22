#!/bin/bash
# Module: slack_data
MODULE_NAME="slack_data"
MODULE_DESCRIPTION="Slack workspaces, downloads, cookies"
MODULE_MITRE_TECHNIQUES="T1539,T1119"

module_run() {
    local mod="$MODULE_NAME"
    local slack_dir="$HOME/Library/Application Support/Slack"

    if [ ! -d "$slack_dir" ]; then
        emit_info "$mod" "Slack not installed"
        return 0
    fi

    emit_finding "$mod" "info" "Slack installation found" "$slack_dir" "T1119"

    # --- Workspaces ---
    local workspaces_file="$slack_dir/storage/slack-workspaces"
    if [ -f "$workspaces_file" ]; then
        local team_names
        team_names=$(cat "$workspaces_file" 2>/dev/null | tr ',' '\n' | grep "team_name" | sed 's/.*"team_name":"\([^"]*\)".*/\1/' | tr '\n' ', ' | sed 's/,$//')
        [ -n "$team_names" ] && emit_finding "$mod" "medium" "Slack workspaces" "$team_names" "T1119"
    fi

    # --- Downloads ---
    local downloads_file="$slack_dir/storage/slack-downloads"
    if [ -f "$downloads_file" ]; then
        local dl_urls
        dl_urls=$(cat "$downloads_file" 2>/dev/null | tr ',' '\n' | grep "http" | head -5 | tr '\n' '; ')
        [ -n "$dl_urls" ] && emit_finding "$mod" "low" "Slack download URLs" "$dl_urls" "T1119"
    fi

    # --- Cookies ---
    local cookies_db="$slack_dir/Cookies"
    if [ -f "$cookies_db" ]; then
        local temp_db="/tmp/bashbelt_slack_cookies_$$"
        if cat "$cookies_db" > "$temp_db" 2>/dev/null; then
            local cookie_count
            cookie_count=$(sqlite3 "$temp_db" "SELECT COUNT(*) FROM cookies;" 2>/dev/null)
            if [ -n "$cookie_count" ] && [ "$cookie_count" -gt 0 ]; then
                emit_finding "$mod" "high" "Slack cookies database ($cookie_count cookies)" "Session hijacking possible if extracted" "T1539"
            fi
            rm -f "$temp_db"
        fi
    fi

    # --- Teams/Discord (bonus) ---
    local teams_dir="$HOME/Library/Application Support/Microsoft Teams"
    if [ -d "$teams_dir" ]; then
        emit_finding "$mod" "info" "Microsoft Teams data found" "$teams_dir" "T1119"
    fi

    local discord_dir="$HOME/Library/Application Support/discord"
    if [ -d "$discord_dir" ]; then
        emit_finding "$mod" "info" "Discord data found" "$discord_dir" "T1119"
    fi

    return 0
}
