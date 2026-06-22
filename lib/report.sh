#!/bin/bash
# BashBelt Report Generator — text summary + HTML report

# Print text summary at end of run
print_summary() {
    local total_duration=$(( SECONDS - _RUN_START_TIME ))

    printf "\n%b========================================%b\n" "$_C_BOLD" "$_C_NC"
    printf "%b  BashBelt v%s — Scan Complete%b\n" "$_C_CYAN" "$BASHBELT_VERSION" "$_C_NC"
    printf "%b========================================%b\n" "$_C_BOLD" "$_C_NC"
    printf "  Host:       %s\n" "$(hostname)"
    printf "  macOS:      %s\n" "$(sw_vers -productVersion 2>/dev/null)"
    printf "  Duration:   %ds\n" "$total_duration"
    printf "  Modules:    %d run\n" "${MODULES_RUN_COUNT:-0}"
    printf "  Findings:   %d total\n" "$TOTAL_FINDING_COUNT"
    printf "  Errors:     %d\n" "$TOTAL_ERROR_COUNT"
    printf "  Output:     %s\n" "$OUTPUT_DIR"

    # Risk score
    local risk_score=0
    # We compute approximate risk from finding count * average severity
    # In practice, score is accumulated per finding in the JSON
    # For text summary, use a simple heuristic
    risk_score=$TOTAL_FINDING_COUNT
    local risk_level="Low"
    if [ $risk_score -gt 60 ]; then
        risk_level="Critical"
    elif [ $risk_score -gt 30 ]; then
        risk_level="High"
    elif [ $risk_score -gt 10 ]; then
        risk_level="Medium"
    fi

    printf "  Risk Level: %b%s%b (%d findings)\n" "$_C_YELLOW" "$risk_level" "$_C_NC" "$risk_score"
    printf "%b========================================%b\n\n" "$_C_BOLD" "$_C_NC"
}

# Generate self-contained HTML report
generate_html_report() {
    local output_file="$1"
    local hostname_val macosver run_timestamp total_duration
    hostname_val=$(hostname)
    macosver=$(sw_vers -productVersion 2>/dev/null || echo "unknown")
    run_timestamp=$(date '+%Y-%m-%d %H:%M:%S')
    total_duration=$(( SECONDS - _RUN_START_TIME ))

    # Build findings rows from text logs
    local findings_html=""
    local f
    for f in "$LOG_DIR"/*.log; do
        [ -f "$f" ] || continue
        local mod_name
        mod_name=$(basename "$f" .log)
        while IFS= read -r line; do
            case "$line" in
                "[critical]"*|"[high]"*|"[medium]"*|"[low]"*|"[info]"*)
                    local sev="${line%%]*}"
                    sev="${sev#[}"
                    local msg="${line#*] }"
                    local row_class="info"
                    case "$sev" in
                        critical) row_class="critical" ;;
                        high)     row_class="high" ;;
                        medium)   row_class="medium" ;;
                        low)      row_class="low" ;;
                    esac
                    # HTML-escape the message
                    msg="${msg//&/&amp;}"
                    msg="${msg//</&lt;}"
                    msg="${msg//>/&gt;}"
                    findings_html="${findings_html}<tr class=\"${row_class}\"><td>${mod_name}</td><td>${sev}</td><td>${msg}</td></tr>"
                    ;;
            esac
        done < "$f"
    done

    cat > "$output_file" << 'HTMLEOF'
<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>BashBelt Report</title>
<style>
body{font-family:-apple-system,BlinkMacSystemFont,sans-serif;margin:2em;background:#1a1a2e;color:#e0e0e0}
h1{color:#00d4ff}h2{color:#7fdbca;border-bottom:1px solid #333;padding-bottom:4px}
table{width:100%;border-collapse:collapse;margin:1em 0}
th{background:#16213e;color:#00d4ff;text-align:left;padding:8px}
td{padding:6px 8px;border-bottom:1px solid #2a2a4a}
tr.critical td{background:#3d0000;color:#ff6b6b}
tr.high td{background:#2d1b00;color:#ffa500}
tr.medium td{background:#2d2d00;color:#ffd700}
tr.low td{background:#0d2d0d;color:#90ee90}
tr.info td{color:#b0b0b0}
.meta{background:#16213e;padding:1em;border-radius:8px;margin-bottom:1em}
.meta span{margin-right:2em}
</style></head><body>
HTMLEOF

    cat >> "$output_file" << METAEOF
<h1>BashBelt Scan Report</h1>
<div class="meta">
<span><b>Host:</b> ${hostname_val}</span>
<span><b>macOS:</b> ${macosver}</span>
<span><b>Date:</b> ${run_timestamp}</span>
<span><b>Duration:</b> ${total_duration}s</span>
<span><b>Findings:</b> ${TOTAL_FINDING_COUNT}</span>
</div>
<h2>Findings</h2>
<table><tr><th>Module</th><th>Severity</th><th>Finding</th></tr>
${findings_html}
</table>
<h2>Module Execution</h2>
<pre>${ALL_MODULE_STATS}</pre>
</body></html>
METAEOF
}

# Diff mode: compare against baseline JSON
run_diff_mode() {
    local baseline_file="$1" current_file="$2"

    if [ ! -f "$baseline_file" ]; then
        printf "%b[!] Baseline file not found: %s%b\n" "$_C_RED" "$baseline_file" "$_C_NC"
        return 1
    fi

    printf "\n%b=== Diff: Current vs Baseline ===%b\n" "$_C_BOLD" "$_C_NC"

    # Simple line-based diff of findings arrays
    # Extract finding titles from both files
    local baseline_findings current_findings
    baseline_findings=$(grep -o '"title":"[^"]*"' "$baseline_file" | sort)
    current_findings=$(grep -o '"title":"[^"]*"' "$current_file" | sort)

    # New findings (in current but not baseline)
    local new_findings
    new_findings=$(comm -13 <(echo "$baseline_findings") <(echo "$current_findings"))
    if [ -n "$new_findings" ]; then
        printf "\n  %bNEW findings:%b\n" "$_C_RED" "$_C_NC"
        echo "$new_findings" | sed 's/"title":"//;s/"//' | while read -r f; do
            printf "    + %s\n" "$f"
        done
    fi

    # Removed findings (in baseline but not current)
    local removed_findings
    removed_findings=$(comm -23 <(echo "$baseline_findings") <(echo "$current_findings"))
    if [ -n "$removed_findings" ]; then
        printf "\n  %bREMOVED findings:%b\n" "$_C_GREEN" "$_C_NC"
        echo "$removed_findings" | sed 's/"title":"//;s/"//' | while read -r f; do
            printf "    - %s\n" "$f"
        done
    fi

    if [ -z "$new_findings" ] && [ -z "$removed_findings" ]; then
        printf "  No changes detected.\n"
    fi
}
