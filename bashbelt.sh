#!/bin/bash
# BashBelt v1.0 — macOS Reconnaissance Tool for Purple Team Engagements
# Inspired by SwiftBelt, rewritten and expanded in Bash
# Requires: bash 3.2+, macOS 12+ (works degraded on older)
# No external dependencies — uses only macOS-shipped tools

set -o pipefail

BASHBELT_VERSION="1.0"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

# --- Defaults ---
OUTPUT_DIR="bashbelt_results_$(date +%Y%m%d_%H%M%S)"
LOG_DIR=""
QUIET_MODE="false"
JSON_MODE="false"
HTML_MODE="false"
MITRE_MODE="false"
NO_COLOR="false"
PRIVILEGED_MODE="false"
DIFF_BASELINE=""
SELECTED_MODULES=()
MODULES_RUN_COUNT=0
_RUN_START_TIME=$SECONDS

# --- Source libraries ---
source "$SCRIPT_DIR/lib/json.sh"
source "$SCRIPT_DIR/lib/core.sh"
source "$SCRIPT_DIR/lib/mitre.sh"
source "$SCRIPT_DIR/lib/report.sh"

# --- Banner ---
print_banner() {
    [ "$QUIET_MODE" = "true" ] && return
    printf "\033[36m"
    cat << 'EOF'
__________               .__   __________       .__   __
\______   \_____    _____|  |__\______   \ ____ |  |_/  |_
 |    |  _/\__  \  /  ___/  |  \|    |  _// __ \|  |\   __\
 |    |   \ / __ \_\___ \|   Y  \    |   \  ___/|  |_|  |
 |______  /(____  /____  >___|  /______  /\___  >____/__|
        \/      \/     \/     \/       \/     \/
          macOS Recon Tool for Purple Teams — v1.0
EOF
    printf "\033[0m\n"
}

# --- Available modules (in execution order) ---
ALL_MODULES=(
    system_info
    security_posture
    security_tools
    tcc_permissions
    local_users
    credentials
    cloud
    persistence
    network
    installed_apps
    developer_tools
    browser
    shell_history
    slack_data
    user_activity
    usb_devices
    icloud
    mdm_domain
)

# --- Help ---
show_help() {
    print_banner
    cat << 'HELPEOF'
USAGE
  ./bashbelt_v1.sh [OPTIONS] [MODULE ...]

OPTIONS
  -h, --help           Show this help
  --version            Show version
  --list-modules       List available modules
  --quiet              Suppress console output (logs still saved)
  --no-color           Disable ANSI color codes
  --privileged         Enable checks that may trigger auth prompts (sudo, keychain unlock)
  --json               Generate consolidated JSON report
  --html               Generate HTML report
  --mitre              Annotate findings with MITRE ATT&CK technique IDs
  --diff <file>        Compare against a baseline JSON report
  --output-dir <dir>   Custom output directory

MODULES
  If no modules specified, all modules run. Specify one or more by name:
    ./bashbelt_v1.sh credentials network persistence

EXAMPLES
  Full scan with JSON + MITRE annotations:
    ./bashbelt_v1.sh --json --mitre

  Quick credential check:
    ./bashbelt_v1.sh credentials cloud

  Compare against last run:
    ./bashbelt_v1.sh --json --diff ./previous_report.json
HELPEOF
}

list_modules() {
    printf "Available BashBelt modules:\n\n"
    local f
    for f in "$SCRIPT_DIR"/modules/*.sh; do
        [ -f "$f" ] || continue
        local name desc
        name=$(grep '^MODULE_NAME=' "$f" | head -1 | cut -d'"' -f2)
        desc=$(grep '^MODULE_DESCRIPTION=' "$f" | head -1 | cut -d'"' -f2)
        printf "  %-20s %s\n" "$name" "$desc"
    done
}

# --- Argument parsing ---
parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            -h|--help)      show_help; exit 0 ;;
            --version)      echo "BashBelt v$BASHBELT_VERSION"; exit 0 ;;
            --list-modules) list_modules; exit 0 ;;
            --quiet)        QUIET_MODE="true" ;;
            --no-color)     NO_COLOR="true" ;;
            --privileged)   PRIVILEGED_MODE="true" ;;
            --json)         JSON_MODE="true" ;;
            --html)         HTML_MODE="true" ;;
            --mitre)        MITRE_MODE="true" ;;
            --diff)
                shift
                DIFF_BASELINE="$1"
                JSON_MODE="true"  # diff requires JSON
                ;;
            --output-dir)
                shift
                OUTPUT_DIR="$1"
                ;;
            -*)
                printf "Unknown option: %s\n" "$1" >&2
                exit 1
                ;;
            *)
                # Module name
                if [ -f "$SCRIPT_DIR/modules/${1}.sh" ]; then
                    SELECTED_MODULES+=("$1")
                else
                    printf "Unknown module: %s (use --list-modules)\n" "$1" >&2
                    exit 1
                fi
                ;;
        esac
        shift
    done
}

# --- Main ---
main() {
    parse_args "$@"

    [ "$NO_COLOR" = "true" ] && disable_colors

    LOG_DIR="$OUTPUT_DIR/logs"
    mkdir -p "$LOG_DIR"

    print_banner

    if [ "$QUIET_MODE" != "true" ]; then
        printf "%b[+] BashBelt v%s — %s%b\n" "$_C_GREEN" "$BASHBELT_VERSION" "$(date '+%Y-%m-%d %H:%M:%S')" "$_C_NC"
        printf "%b[+] Output: %s%b\n\n" "$_C_GREEN" "$OUTPUT_DIR" "$_C_NC"
    fi

    # Determine which modules to run
    local modules_to_run=()
    if [ ${#SELECTED_MODULES[@]} -gt 0 ]; then
        modules_to_run=("${SELECTED_MODULES[@]}")
    else
        modules_to_run=("${ALL_MODULES[@]}")
    fi

    # Run modules
    local mod_name
    for mod_name in "${modules_to_run[@]}"; do
        local mod_file="$SCRIPT_DIR/modules/${mod_name}.sh"
        if [ -f "$mod_file" ]; then
            # Source the module (defines MODULE_NAME, MODULE_DESCRIPTION, MODULE_MITRE_TECHNIQUES, module_run)
            source "$mod_file"
            run_module "$MODULE_NAME" "$MODULE_DESCRIPTION" "$MODULE_MITRE_TECHNIQUES"
            MODULES_RUN_COUNT=$(( MODULES_RUN_COUNT + 1 ))
        fi
    done

    # --- Generate reports ---
    if [ "$JSON_MODE" = "true" ]; then
        local json_file="$OUTPUT_DIR/report.json"
        generate_json_report "$json_file"
        [ "$QUIET_MODE" != "true" ] && printf "\n%b[+] JSON report: %s%b\n" "$_C_GREEN" "$json_file" "$_C_NC"
    fi

    if [ "$HTML_MODE" = "true" ]; then
        local html_file="$OUTPUT_DIR/report.html"
        generate_html_report "$html_file"
        [ "$QUIET_MODE" != "true" ] && printf "%b[+] HTML report: %s%b\n" "$_C_GREEN" "$html_file" "$_C_NC"
    fi

    if [ "$MITRE_MODE" = "true" ]; then
        print_mitre_summary
    fi

    # --- Diff mode ---
    if [ -n "$DIFF_BASELINE" ]; then
        run_diff_mode "$DIFF_BASELINE" "$OUTPUT_DIR/report.json"
    fi

    # --- Summary ---
    print_summary
}

main "$@"
