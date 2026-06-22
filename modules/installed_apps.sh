#!/bin/bash
# Module: installed_apps
MODULE_NAME="installed_apps"
MODULE_DESCRIPTION="Applications, kernel extensions, system extensions, certificates"
MODULE_MITRE_TECHNIQUES="T1518,T1547.006,T1553.004"

module_run() {
    local mod="$MODULE_NAME"

    # --- Installed Applications (non-Apple) ---
    local apps
    apps=$(find /Applications -maxdepth 2 -name "*.app" -type d 2>/dev/null | sed 's|/Applications/||;s|\.app.*||' | sort)
    if [ -n "$apps" ]; then
        local app_count
        app_count=$(echo "$apps" | wc -l | tr -d ' ')
        emit_finding "$mod" "info" "Installed applications: $app_count" "" "T1518"

        # Flag potentially interesting apps
        echo "$apps" | while read -r app; do
            case "$app" in
                *[Vv]irtualBox*|*VMware*|*[Pp]arallels*|*UTM*)
                    emit_finding "$mod" "low" "Virtualization software: $app" "" "T1518" ;;
                *[Ww]ireshark*|*[Bb]urp*|*[Nn]map*|*[Mm]etasploit*|*[Gg]hidra*|*[Hh]opper*)
                    emit_finding "$mod" "low" "Security/RE tool: $app" "" "T1518" ;;
                *[Tt]eam[Vv]iewer*|*AnyDesk*|*[Rr]ust[Dd]esk*)
                    emit_finding "$mod" "medium" "Remote access tool: $app" "" "T1518" ;;
            esac
        done
    fi

    # --- Kernel Extensions (kextstat) ---
    local kexts
    kexts=$(kextstat 2>/dev/null | grep -v "com.apple" | tail -n +2 | awk '{print $6}')
    if [ -n "$kexts" ]; then
        local kext_count
        kext_count=$(echo "$kexts" | wc -l | tr -d ' ')
        emit_finding "$mod" "medium" "Third-party kernel extensions ($kext_count)" "$kexts" "T1547.006"
    fi

    # --- System Extensions ---
    local sysexts
    sysexts=$(systemextensionsctl list 2>/dev/null | grep -E "enabled|activated" | grep -v "com.apple")
    if [ -n "$sysexts" ]; then
        local sysext_count
        sysext_count=$(echo "$sysexts" | wc -l | tr -d ' ')
        emit_finding "$mod" "info" "Third-party system extensions ($sysext_count)" "$sysexts" "T1547.006"
    fi

    # --- Added CA Certificates (can trigger keychain unlock dialog) ---
    if [ "$PRIVILEGED_MODE" = "true" ]; then
        local added_certs
        added_certs=$(security find-certificate -a /Library/Keychains/System.keychain 2>/dev/null | grep "labl" | grep -v "Apple" | grep -v "DigiCert" | grep -v "VeriSign" | grep -v "GlobalSign" | grep -v "Entrust" | grep -v "GeoTrust" | head -10)
        if [ -n "$added_certs" ]; then
            local cert_list
            cert_list=$(echo "$added_certs" | sed 's/.*"labl"<blob>="\([^"]*\)".*/\1/' | tr '\n' ', ' | sed 's/,$//')
            emit_finding "$mod" "medium" "Non-standard CA certificates in System keychain" "$cert_list" "T1553.004"
        fi

        local user_certs
        user_certs=$(security find-certificate -a "$HOME/Library/Keychains/login.keychain-db" 2>/dev/null | grep "labl" | wc -l | tr -d ' ')
        [ "$user_certs" -gt 0 ] && emit_info "$mod" "User login keychain certificates: $user_certs"
    else
        emit_info "$mod" "Skipping certificate store check (use --privileged to enable)"
    fi

    # --- Homebrew packages ---
    if command -v brew > /dev/null 2>&1; then
        local brew_count
        brew_count=$(brew list 2>/dev/null | wc -l | tr -d ' ')
        emit_finding "$mod" "info" "Homebrew packages installed: $brew_count" "" "T1518"
    fi

    return 0
}
