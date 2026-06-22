#!/bin/bash
# Module: persistence
MODULE_NAME="persistence"
MODULE_DESCRIPTION="LaunchAgents, LaunchDaemons, login items, cron, hooks, hidden executables"
MODULE_MITRE_TECHNIQUES="T1543.001,T1543.004,T1547.011,T1547.015,T1053.003,T1053.005"

module_run() {
    local mod="$MODULE_NAME"

    # --- User LaunchAgents ---
    local user_agents="$HOME/Library/LaunchAgents"
    if [ -d "$user_agents" ]; then
        local agent_count
        agent_count=$(find "$user_agents" -name "*.plist" -type f 2>/dev/null | wc -l | tr -d ' ')
        if [ "$agent_count" -gt 0 ]; then
            local agents_list
            agents_list=$(find "$user_agents" -name "*.plist" -type f -exec basename {} \; 2>/dev/null | tr '\n' ', ' | sed 's/,$//')
            emit_finding "$mod" "medium" "User LaunchAgents ($agent_count)" "$agents_list" "T1543.001"
        fi
    fi

    # --- System LaunchAgents ---
    if [ -d "/Library/LaunchAgents" ]; then
        local sys_agent_count
        sys_agent_count=$(find /Library/LaunchAgents -name "*.plist" -type f 2>/dev/null | wc -l | tr -d ' ')
        if [ "$sys_agent_count" -gt 0 ]; then
            local sys_agents
            sys_agents=$(find /Library/LaunchAgents -name "*.plist" -type f -exec basename {} \; 2>/dev/null | grep -v "^com.apple" | tr '\n' ', ' | sed 's/,$//')
            [ -n "$sys_agents" ] && emit_finding "$mod" "medium" "Third-party system LaunchAgents" "$sys_agents" "T1543.001"
        fi
    fi

    # --- System LaunchDaemons ---
    if [ -d "/Library/LaunchDaemons" ]; then
        local daemons
        daemons=$(find /Library/LaunchDaemons -name "*.plist" -type f -exec basename {} \; 2>/dev/null | grep -v "^com.apple" | tr '\n' ', ' | sed 's/,$//')
        [ -n "$daemons" ] && emit_finding "$mod" "medium" "Third-party LaunchDaemons" "$daemons" "T1543.004"
    fi

    # --- Login Items (modern: sfltool on Ventura+) ---
    if command -v sfltool > /dev/null 2>&1; then
        local btm_items
        btm_items=$(sfltool dumpbtm 2>/dev/null | grep -E "name|developer" | head -20)
        [ -n "$btm_items" ] && emit_finding "$mod" "info" "Background Task Management items" "$btm_items" "T1547.015"
    fi

    # --- Login Items (legacy plist) ---
    local login_items_plist="$HOME/Library/Preferences/com.apple.loginitems.plist"
    if [ -f "$login_items_plist" ]; then
        local items
        items=$(plutil -p "$login_items_plist" 2>/dev/null | grep -o '"[^"]*"' | tr '\n' ', ' | sed 's/,$//')
        [ -n "$items" ] && emit_finding "$mod" "medium" "Login items (plist)" "$items" "T1547.015"
    fi

    # --- Cron Jobs ---
    local user_cron
    user_cron=$(crontab -l 2>/dev/null)
    if [ -n "$user_cron" ]; then
        emit_finding "$mod" "medium" "User cron jobs found" "$user_cron" "T1053.003"
    fi

    if [ -f "/etc/crontab" ]; then
        local sys_cron
        sys_cron=$(grep -v '^#' /etc/crontab 2>/dev/null | grep -v '^$')
        [ -n "$sys_cron" ] && emit_finding "$mod" "medium" "System crontab entries" "$sys_cron" "T1053.003"
    fi

    # --- at jobs ---
    local at_jobs
    at_jobs=$(at -l 2>/dev/null)
    [ -n "$at_jobs" ] && emit_finding "$mod" "medium" "'at' jobs scheduled" "$at_jobs" "T1053.005"

    # --- Login/Logout Hooks ---
    local login_hook logout_hook
    login_hook=$(defaults read com.apple.loginwindow LoginHook 2>/dev/null)
    logout_hook=$(defaults read com.apple.loginwindow LogoutHook 2>/dev/null)
    [ -n "$login_hook" ] && emit_finding "$mod" "high" "LoginHook configured" "$login_hook" "T1547.011"
    [ -n "$logout_hook" ] && emit_finding "$mod" "high" "LogoutHook configured" "$logout_hook" "T1547.011"

    # --- Startup Items (legacy) ---
    if [ -d "/Library/StartupItems" ]; then
        local startup
        startup=$(ls /Library/StartupItems 2>/dev/null)
        [ -n "$startup" ] && emit_finding "$mod" "high" "Legacy StartupItems found" "$startup" "T1547.011"
    fi

    # --- Hidden executables in temp dirs ---
    local hidden_exec
    hidden_exec=$(find /tmp /var/tmp /private/var/tmp -type f -perm -111 -name ".*" 2>/dev/null)
    if [ -n "$hidden_exec" ]; then
        emit_finding "$mod" "critical" "Hidden executables in temp directories" "$hidden_exec" "T1543.001"
    fi

    # --- Suspicious executables in /Users/Shared ---
    local shared_exec
    shared_exec=$(find /Users/Shared -type f -perm -111 2>/dev/null | head -10)
    [ -n "$shared_exec" ] && emit_finding "$mod" "high" "Executables in /Users/Shared" "$shared_exec" "T1543.001"

    # --- Periodic scripts ---
    local dir
    for dir in /etc/periodic/daily /etc/periodic/weekly /etc/periodic/monthly; do
        if [ -d "$dir" ]; then
            local custom_scripts
            custom_scripts=$(find "$dir" -type f ! -name "*.bak" 2>/dev/null | wc -l | tr -d ' ')
            [ "$custom_scripts" -gt 0 ] && emit_info "$mod" "Periodic scripts in $dir: $custom_scripts"
        fi
    done

    return 0
}
