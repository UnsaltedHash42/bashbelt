#!/bin/bash
# Module: security_tools
MODULE_NAME="security_tools"
MODULE_DESCRIPTION="Detect installed security, EDR, and monitoring tools"
MODULE_MITRE_TECHNIQUES="T1518.001"

module_run() {
    local mod="$MODULE_NAME"
    local found=0

    # Tool entries: "Name|ProcessPattern|FilePath1|FilePath2"
    local tools=(
        "CrowdStrike Falcon|falcond|/Library/CS/falcond|/Applications/Falcon.app/Contents/Resources"
        "SentinelOne|sentinelone|/Library/Sentinel|"
        "Carbon Black|CbOsxSensorService|/Applications/CarbonBlack/CbOsxSensorService|/Applications/Confer.app"
        "ESET|ERAAgent|/Library/Application Support/com.eset.remoteadministrator.agent|"
        "Little Snitch|at.obdev.LittleSnitchDaemon|/Library/Little Snitch|"
        "FireEye HX|xagt|/Library/FireEye/xagt|"
        "Cisco AMP|ampdaemon|/opt/cisco/amp|"
        "JAMF|jamf|/usr/local/bin/jamf|/usr/local/jamf"
        "Malwarebytes|RTProtectionDaemon|/Library/Application Support/Malwarebytes|"
        "osquery|osqueryd|/usr/local/bin/osqueryi|/usr/local/bin/osqueryd"
        "Sophos|SophosScanD|/Library/Sophos Anti-Virus|"
        "LuLu Firewall|LuLu|/Library/Objective-See/Lulu|/Applications/LuLu.app"
        "BlockBlock|BlockBlock|/Applications/BlockBlock Helper.app|"
        "OverSight|OverSight|/Applications/OverSight.app|"
        "KnockKnock|KnockKnock|/Applications/KnockKnock.app|"
        "ReiKey|ReiKey|/Applications/ReiKey.app|"
        "ProcessMonitor|ProcessMonitor|/Applications/ProcessMonitor.app|"
        "FileMonitor|FileMonitor|/Applications/FileMonitor.app|"
        "Netiquette|Netiquette|/Applications/Netiquette.app|"
        "OpenDNS|OpenDNSDiagnostic|/Library/Application Support/OpenDNS Roaming Client|"
        "GlobalProtect|PanGPS|/Library/PaloAltoNetworks|"
        "Pulse VPN|PulseTray|/Applications/Pulse Secure.app|"
        "Microsoft Defender|wdavdaemon|/Library/Application Support/Microsoft Defender|"
        "Kandji|kandji-daemon|/Library/Kandji|"
        "Huntress|huntress|/Library/Huntress|"
        "Tanium|TaniumClient|/Library/Tanium|"
    )

    local entry
    for entry in "${tools[@]}"; do
        local tool_name proc_pattern file1 file2
        IFS='|' read -r tool_name proc_pattern file1 file2 <<< "$entry"

        local detected_via=""

        # Process check
        if [ -n "$proc_pattern" ] && pgrep -f "$proc_pattern" > /dev/null 2>&1; then
            detected_via="running process"
        fi

        # File check
        if [ -n "$file1" ] && [ -e "$file1" ]; then
            if [ -n "$detected_via" ]; then
                detected_via="$detected_via + installed"
            else
                detected_via="installed files"
            fi
        elif [ -n "$file2" ] && [ -e "$file2" ]; then
            if [ -n "$detected_via" ]; then
                detected_via="$detected_via + installed"
            else
                detected_via="installed files"
            fi
        fi

        if [ -n "$detected_via" ]; then
            emit_finding "$mod" "info" "$tool_name detected" "Via: $detected_via" "T1518.001"
            found=1
        fi
    done

    if [ $found -eq 0 ]; then
        emit_finding "$mod" "high" "No security products detected" "No EDR, AV, or monitoring tools found on this host" "T1518.001"
    fi

    return 0
}
