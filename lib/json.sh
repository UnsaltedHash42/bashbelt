#!/bin/bash
# Pure-bash JSON helpers for BashBelt (bash 3.2 compatible, no jq)

# Escape a string for JSON embedding
json_escape() {
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//$'\n'/\\n}"
    s="${s//$'\r'/\\r}"
    s="${s//$'\t'/\\t}"
    printf '%s' "$s"
}

# Build the consolidated JSON report
# Called at end of run by the orchestrator
generate_json_report() {
    local output_file="$1"
    local hostname_val macosver serial_num run_timestamp total_duration

    hostname_val=$(json_escape "$(hostname)")
    macosver=$(json_escape "$(sw_vers -productVersion 2>/dev/null || echo unknown)")
    serial_num=$(json_escape "$(ioreg -l | grep IOPlatformSerialNumber | awk -F'"' '{print $4}' 2>/dev/null || echo unknown)")
    run_timestamp=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
    total_duration=$(( SECONDS - _RUN_START_TIME ))

    cat > "$output_file" << ENDJSON
{
  "meta": {
    "tool": "BashBelt",
    "version": "${BASHBELT_VERSION}",
    "hostname": "${hostname_val}",
    "macos_version": "${macosver}",
    "serial_number": "${serial_num}",
    "timestamp": "${run_timestamp}",
    "execution_time_seconds": ${total_duration},
    "modules_run": ${MODULES_RUN_COUNT:-0},
    "total_findings": ${TOTAL_FINDING_COUNT},
    "total_errors": ${TOTAL_ERROR_COUNT}
  },
  "findings": [${ALL_FINDINGS_JSON}],
  "module_stats": [${ALL_MODULE_STATS}]
}
ENDJSON
}
