#!/bin/bash
# Module: mdm_domain
MODULE_NAME="mdm_domain"
MODULE_DESCRIPTION="Active Directory binding, MDM enrollment, configuration profiles"
MODULE_MITRE_TECHNIQUES="T1082,T1069,T1518"

module_run() {
    local mod="$MODULE_NAME"

    # --- Active Directory ---
    local ad_nodes
    ad_nodes=$(dscl localhost -list /Active\ Directory 2>/dev/null)
    if [ -n "$ad_nodes" ]; then
        emit_finding "$mod" "medium" "Host joined to Active Directory" "$ad_nodes" "T1082"

        local ad_details
        ad_details=$(dscl localhost -read /Active\ Directory/All\ Domains 2>/dev/null | head -10)
        [ -n "$ad_details" ] && emit_finding "$mod" "info" "AD domain details" "$ad_details" "T1069"
    fi

    # --- NoMAD ---
    if [ -e "/Applications/NoMAD.app" ]; then
        local nomad_domain
        nomad_domain=$(defaults read com.trusourcelabs.NoMAD ADDomain 2>/dev/null)
        emit_finding "$mod" "info" "NoMAD installed (AD domain: ${nomad_domain:-unknown})" "" "T1082"
    fi

    # --- Jamf Connect ---
    if [ -e "/Applications/Jamf Connect.app" ]; then
        emit_finding "$mod" "info" "Jamf Connect installed" "" "T1082"
    fi

    # --- MDM enrollment ---
    if command -v profiles > /dev/null 2>&1; then
        local enrollment
        enrollment=$(profiles status -type enrollment 2>&1)
        if echo "$enrollment" | grep -qi "enrolled"; then
            emit_finding "$mod" "info" "Device is MDM enrolled" "$enrollment" "T1082"
        fi

        # Configuration profiles
        local profile_list
        profile_list=$(profiles -L 2>/dev/null | grep -E "profileIdentifier|attribute" | head -20)
        [ -n "$profile_list" ] && emit_finding "$mod" "info" "Configuration profiles installed" "$profile_list" "T1518"
    fi

    # --- Jamf ---
    if [ -f "/usr/local/bin/jamf" ] || [ -d "/Library/Application Support/JAMF" ]; then
        emit_finding "$mod" "info" "Jamf Pro MDM detected" "" "T1518"
        local jamf_url
        jamf_url=$(defaults read /Library/Preferences/com.jamfsoftware.jamf.plist jss_url 2>/dev/null)
        [ -n "$jamf_url" ] && emit_finding "$mod" "info" "Jamf server: $jamf_url" "" "T1518"
    fi

    # --- Microsoft Intune ---
    if [ -d "/Library/Intune" ] || [ -e "/Library/Application Support/Microsoft/IntuneMAMSync" ]; then
        emit_finding "$mod" "info" "Microsoft Intune MDM detected" "" "T1518"
    fi

    # --- VMware Workspace ONE ---
    if [ -d "/Library/Application Support/AirWatch" ]; then
        emit_finding "$mod" "info" "VMware Workspace ONE detected" "" "T1518"
    fi

    # --- Kandji ---
    if [ -d "/Library/Kandji" ]; then
        emit_finding "$mod" "info" "Kandji MDM detected" "" "T1518"
    fi

    # --- Managed Preferences ---
    if [ -d "/Library/Managed Preferences" ]; then
        local managed_count
        managed_count=$(find "/Library/Managed Preferences" -name "*.plist" -type f 2>/dev/null | wc -l | tr -d ' ')
        [ "$managed_count" -gt 0 ] && emit_finding "$mod" "info" "MDM-managed preferences: $managed_count policies" "" "T1518"
    fi

    return 0
}
