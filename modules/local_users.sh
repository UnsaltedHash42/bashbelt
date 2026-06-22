#!/bin/bash
# Module: local_users
MODULE_NAME="local_users"
MODULE_DESCRIPTION="Local accounts, admin users, sudo access"
MODULE_MITRE_TECHNIQUES="T1087,T1033,T1069"

module_run() {
    local mod="$MODULE_NAME"

    # --- Local users from /Users ---
    local users
    users=$(ls /Users 2>/dev/null | grep -v "^Shared$" | grep -v "^\." | tr '\n' ', ' | sed 's/,$//')
    [ -n "$users" ] && emit_finding "$mod" "info" "Local users: $users" "" "T1087"

    # --- Admin group members ---
    local admins
    admins=$(dscl . -read /Groups/admin GroupMembership 2>/dev/null | sed 's/GroupMembership: //')
    [ -n "$admins" ] && emit_finding "$mod" "medium" "Admin group members: $admins" "" "T1069"

    # --- Current user groups ---
    local my_groups
    my_groups=$(id -Gn 2>/dev/null | tr ' ' ', ')
    [ -n "$my_groups" ] && emit_finding "$mod" "info" "Current user groups: $my_groups" "" "T1069"

    # --- Sudo access ---
    if [ -r "/etc/sudoers" ]; then
        local sudoers_content
        sudoers_content=$(grep -v '^#' /etc/sudoers 2>/dev/null | grep -v '^$' | grep -v "^Defaults")
        [ -n "$sudoers_content" ] && emit_finding "$mod" "medium" "Sudoers entries" "$sudoers_content" "T1069"
    fi

    # Check if current user can sudo without password (--privileged only, can trigger TouchID)
    if [ "$PRIVILEGED_MODE" = "true" ]; then
        if sudo -n -l 2>/dev/null | grep -q "NOPASSWD"; then
            emit_finding "$mod" "high" "Current user has NOPASSWD sudo entries" "" "T1069"
        fi
    else
        emit_info "$mod" "Skipping sudo probe (use --privileged to enable)"
    fi

    # --- Recently logged-in users ---
    local last_logins
    last_logins=$(last -5 2>/dev/null | head -5)
    [ -n "$last_logins" ] && emit_finding "$mod" "info" "Recent logins" "$last_logins" "T1033"

    # --- User password policy (non-interactive check) ---
    local pw_policy
    pw_policy=$(pwpolicy -getaccountpolicies 2>/dev/null </dev/null | grep -c "policy" 2>/dev/null || echo 0)
    if [ "$pw_policy" -gt 0 ] 2>/dev/null; then
        emit_info "$mod" "Password policies configured: $pw_policy"
    else
        emit_finding "$mod" "low" "No password policies configured" "" "T1201"
    fi

    return 0
}
