#!/bin/bash
# BashBelt Core Library — logging, timing, finding emission, module execution

# --- Globals set by orchestrator before sourcing modules ---
# OUTPUT_DIR, LOG_DIR, QUIET_MODE, JSON_MODE, MITRE_MODE, NO_COLOR

# --- Color codes (overridden to empty if --no-color) ---
_C_GREEN="\033[32m"
_C_YELLOW="\033[33m"
_C_RED="\033[31m"
_C_CYAN="\033[36m"
_C_BOLD="\033[1m"
_C_NC="\033[0m"

disable_colors() {
    _C_GREEN="" _C_YELLOW="" _C_RED="" _C_CYAN="" _C_BOLD="" _C_NC=""
}

# --- Timing ---
_MODULE_START_TIME=0

start_timer() {
    _MODULE_START_TIME=$SECONDS
}

stop_timer() {
    echo $(( SECONDS - _MODULE_START_TIME ))
}

# --- Finding counters (per-module, reset by run_module) ---
_FINDING_COUNT=0
_ERROR_COUNT=0
_FINDINGS_JSON=""

# --- Severity levels ---
severity_score() {
    case "$1" in
        critical) echo 10 ;;
        high)     echo 7 ;;
        medium)   echo 4 ;;
        low)      echo 2 ;;
        info)     echo 0 ;;
        *)        echo 0 ;;
    esac
}

# --- Core output functions ---

# emit_finding MODULE SEVERITY TITLE DETAILS [MITRE_ID]
emit_finding() {
    local module="$1" severity="$2" title="$3" details="$4" mitre_id="${5:-}"
    local logfile="$LOG_DIR/${module}.log"
    local jsonfile="$LOG_DIR/${module}.json"
    local timestamp
    timestamp=$(date -u '+%Y-%m-%dT%H:%M:%SZ')

    _FINDING_COUNT=$(( _FINDING_COUNT + 1 ))

    # Severity color
    local sev_color=""
    case "$severity" in
        critical|high) sev_color="$_C_RED" ;;
        medium)        sev_color="$_C_YELLOW" ;;
        *)             sev_color="$_C_GREEN" ;;
    esac

    # Console output
    if [ "$QUIET_MODE" != "true" ]; then
        local mitre_suffix=""
        if [ "$MITRE_MODE" = "true" ] && [ -n "$mitre_id" ]; then
            mitre_suffix=" ${_C_CYAN}[${mitre_id}]${_C_NC}"
        fi
        printf "%b[%s]%b %s%b\n" "$sev_color" "$severity" "$_C_NC" "$title" "$mitre_suffix"
        if [ -n "$details" ]; then
            printf "    %s\n" "$details"
        fi
    fi

    # Text log (no colors)
    printf "[%s] %s\n" "$severity" "$title" >> "$logfile"
    if [ -n "$details" ]; then
        printf "    %s\n" "$details" >> "$logfile"
    fi

    # JSON accumulation
    if [ "$JSON_MODE" = "true" ]; then
        local esc_title esc_details esc_module
        esc_title=$(json_escape "$title")
        esc_details=$(json_escape "$details")
        esc_module=$(json_escape "$module")
        local score
        score=$(severity_score "$severity")

        local entry
        entry=$(printf '{"module":"%s","timestamp":"%s","severity":"%s","score":%d,"title":"%s","details":"%s","mitre_technique":"%s"}' \
            "$esc_module" "$timestamp" "$severity" "$score" "$esc_title" "$esc_details" "$mitre_id")

        if [ -n "$_FINDINGS_JSON" ]; then
            _FINDINGS_JSON="${_FINDINGS_JSON},${entry}"
        else
            _FINDINGS_JSON="$entry"
        fi
        echo "$entry" >> "$jsonfile"
    fi
}

# emit_info MODULE MESSAGE
emit_info() {
    local module="$1" message="$2"
    local logfile="$LOG_DIR/${module}.log"

    if [ "$QUIET_MODE" != "true" ]; then
        printf "%b[+]%b %s\n" "$_C_GREEN" "$_C_NC" "$message"
    fi
    printf "[+] %s\n" "$message" >> "$logfile"
}

# emit_header MODULE TITLE
emit_header() {
    local module="$1" title="$2"
    local logfile="$LOG_DIR/${module}.log"

    if [ "$QUIET_MODE" != "true" ]; then
        printf "\n%b=== %s ===%b\n" "$_C_BOLD" "$title" "$_C_NC"
    fi
    printf "=== %s ===\n" "$title" >> "$logfile"
}

# emit_error MODULE MESSAGE
emit_error() {
    local module="$1" message="$2"
    local logfile="$LOG_DIR/${module}.log"

    _ERROR_COUNT=$(( _ERROR_COUNT + 1 ))

    if [ "$QUIET_MODE" != "true" ]; then
        printf "%b[!] %s%b\n" "$_C_RED" "$message" "$_C_NC"
    fi
    printf "[!] ERROR: %s\n" "$message" >> "$logfile"
}

# --- Module execution wrapper ---
# ALL_MODULE_STATS accumulates JSON array entries for the report
ALL_MODULE_STATS=""
ALL_FINDINGS_JSON=""
TOTAL_FINDING_COUNT=0
TOTAL_ERROR_COUNT=0

run_module() {
    local mod_name="$1" mod_desc="$2" mod_mitre="$3"
    local logfile="$LOG_DIR/${mod_name}.log"
    local jsonfile="$LOG_DIR/${mod_name}.json"

    # Reset per-module counters
    _FINDING_COUNT=0
    _ERROR_COUNT=0
    _FINDINGS_JSON=""

    # Init log files
    : > "$logfile"
    if [ "$JSON_MODE" = "true" ]; then
        : > "$jsonfile"
    fi

    emit_header "$mod_name" "$mod_desc"
    start_timer

    # Run module function (stdin from /dev/null to prevent any credential prompts)
    local status="success"
    module_run < /dev/null 2>/dev/null
    local rc=$?
    if [ $rc -eq 2 ]; then
        status="skipped"
    elif [ $rc -ne 0 ] || [ $_ERROR_COUNT -gt 0 ]; then
        status="partial"
    fi

    local duration
    duration=$(stop_timer)

    # Accumulate stats
    TOTAL_FINDING_COUNT=$(( TOTAL_FINDING_COUNT + _FINDING_COUNT ))
    TOTAL_ERROR_COUNT=$(( TOTAL_ERROR_COUNT + _ERROR_COUNT ))

    local stat_entry
    stat_entry=$(printf '{"module":"%s","status":"%s","duration_seconds":%d,"findings":%d,"errors":%d}' \
        "$mod_name" "$status" "$duration" "$_FINDING_COUNT" "$_ERROR_COUNT")

    if [ -n "$ALL_MODULE_STATS" ]; then
        ALL_MODULE_STATS="${ALL_MODULE_STATS},${stat_entry}"
    else
        ALL_MODULE_STATS="$stat_entry"
    fi

    # Accumulate findings
    if [ -n "$_FINDINGS_JSON" ]; then
        if [ -n "$ALL_FINDINGS_JSON" ]; then
            ALL_FINDINGS_JSON="${ALL_FINDINGS_JSON},${_FINDINGS_JSON}"
        else
            ALL_FINDINGS_JSON="$_FINDINGS_JSON"
        fi
    fi

    # Print module footer
    if [ "$QUIET_MODE" != "true" ]; then
        printf "%b  [%s] %d findings in %ds%b\n" "$_C_CYAN" "$status" "$_FINDING_COUNT" "$duration" "$_C_NC"
    fi
}
