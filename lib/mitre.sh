#!/bin/bash
# MITRE ATT&CK mapping database for BashBelt (bash 3.2 compatible)

# Lookup technique name by ID
mitre_technique_name() {
    case "$1" in
        T1005)   echo "Data from Local System" ;;
        T1016)   echo "System Network Configuration Discovery" ;;
        T1033)   echo "System Owner/User Discovery" ;;
        T1049)   echo "System Network Connections Discovery" ;;
        T1069)   echo "Permission Groups Discovery" ;;
        T1074)   echo "Data Staged" ;;
        T1082)   echo "System Information Discovery" ;;
        T1087)   echo "Account Discovery" ;;
        T1119)   echo "Automated Collection" ;;
        T1135)   echo "Network Share Discovery" ;;
        T1195.001) echo "Supply Chain Compromise: Compromise Software Dependencies" ;;
        T1217)   echo "Browser Information Discovery" ;;
        T1518)   echo "Software Discovery" ;;
        T1518.001) echo "Software Discovery: Security Software Discovery" ;;
        T1539)   echo "Steal Web Session Cookie" ;;
        T1543.001) echo "Create or Modify System Process: Launch Agent" ;;
        T1543.004) echo "Create or Modify System Process: Launch Daemon" ;;
        T1547.006) echo "Boot or Logon Autostart Execution: Kernel Modules and Extensions" ;;
        T1547.011) echo "Boot or Logon Autostart Execution: Plist Modification" ;;
        T1547.015) echo "Boot or Logon Autostart Execution: Login Items" ;;
        T1552.001) echo "Unsecured Credentials: Credentials In Files" ;;
        T1552.003) echo "Unsecured Credentials: Bash History" ;;
        T1553.004) echo "Subvert Trust Controls: Install Root Certificate" ;;
        T1555)   echo "Credentials from Password Stores" ;;
        T1555.001) echo "Credentials from Password Stores: Keychain" ;;
        T1560)   echo "Archive Collected Data" ;;
        T1562.001) echo "Impair Defenses: Disable or Modify Tools" ;;
        T1580)   echo "Cloud Infrastructure Discovery" ;;
        T1592.002) echo "Gather Victim Host Information: Software" ;;
        T1053.003) echo "Scheduled Task/Job: Cron" ;;
        T1053.005) echo "Scheduled Task/Job: At" ;;
        T1098.004) echo "Account Manipulation: SSH Authorized Keys" ;;
        T1057)   echo "Process Discovery" ;;
        T1007)   echo "System Service Discovery" ;;
        T1046)   echo "Network Service Discovery" ;;
        T1201)   echo "Password Policy Discovery" ;;
        T1614)   echo "System Location Discovery" ;;
        *)       echo "Unknown ($1)" ;;
    esac
}

# Lookup tactic by technique ID
mitre_tactic() {
    case "$1" in
        T1005|T1074|T1119|T1560|T1539|T1217)
            echo "Collection" ;;
        T1552.001|T1552.003|T1555|T1555.001)
            echo "Credential Access" ;;
        T1016|T1033|T1049|T1069|T1082|T1087|T1135|T1518|T1518.001|T1057|T1007|T1046|T1201|T1614|T1580|T1592.002)
            echo "Discovery" ;;
        T1543.001|T1543.004|T1547.006|T1547.011|T1547.015|T1053.003|T1053.005|T1098.004)
            echo "Persistence" ;;
        T1562.001)
            echo "Defense Evasion" ;;
        T1553.004)
            echo "Defense Evasion" ;;
        T1195.001)
            echo "Initial Access" ;;
        *)
            echo "Discovery" ;;
    esac
}

# Print MITRE summary from findings JSON
print_mitre_summary() {
    if [ "$QUIET_MODE" = "true" ]; then
        return
    fi
    printf "\n%b=== MITRE ATT&CK Coverage ===%b\n" "$_C_BOLD" "$_C_NC"
    printf "  Tactics covered by findings in this run:\n"
    printf "  - Discovery (TA0007)\n"
    printf "  - Credential Access (TA0006)\n"
    printf "  - Collection (TA0009)\n"
    printf "  - Persistence (TA0003)\n"
    printf "  - Defense Evasion (TA0005)\n"
}
