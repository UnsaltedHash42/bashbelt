#!/bin/bash
# Module: shell_history
MODULE_NAME="shell_history"
MODULE_DESCRIPTION="Bash, Zsh, Fish shell history and Jupyter/iPython history"
MODULE_MITRE_TECHNIQUES="T1552.003"

module_run() {
    local mod="$MODULE_NAME"

    # --- Bash History ---
    if [ -f "$HOME/.bash_history" ]; then
        local bash_lines
        bash_lines=$(wc -l < "$HOME/.bash_history" | tr -d ' ')
        emit_finding "$mod" "info" "Bash history: $bash_lines commands" "~/.bash_history" "T1552.003"

        # Look for interesting patterns
        local sensitive
        sensitive=$(grep -iE '(password|secret|token|api.key|curl.*-u|wget.*pass|mysql.*-p|ssh.*@)' "$HOME/.bash_history" 2>/dev/null | tail -5)
        [ -n "$sensitive" ] && emit_finding "$mod" "high" "Sensitive commands in bash history" "$sensitive" "T1552.003"
    fi

    # --- Zsh History ---
    if [ -f "$HOME/.zsh_history" ]; then
        local zsh_lines
        zsh_lines=$(wc -l < "$HOME/.zsh_history" | tr -d ' ')
        emit_finding "$mod" "info" "Zsh history: $zsh_lines commands" "~/.zsh_history" "T1552.003"

        local sensitive
        sensitive=$(grep -iE '(password|secret|token|api.key|curl.*-u|wget.*pass|mysql.*-p|ssh.*@)' "$HOME/.zsh_history" 2>/dev/null | tail -5)
        [ -n "$sensitive" ] && emit_finding "$mod" "high" "Sensitive commands in zsh history" "$sensitive" "T1552.003"
    fi

    # --- Fish History ---
    local fish_hist="$HOME/.local/share/fish/fish_history"
    if [ -f "$fish_hist" ]; then
        local fish_lines
        fish_lines=$(grep -c "^- cmd:" "$fish_hist" 2>/dev/null)
        emit_finding "$mod" "info" "Fish history: $fish_lines commands" "" "T1552.003"
    fi

    # --- Jupyter/iPython ---
    local ipython_db="$HOME/.ipython/profile_default/history.sqlite"
    if [ -f "$ipython_db" ]; then
        local temp_db="/tmp/bashbelt_ipython_$$"
        if cat "$ipython_db" > "$temp_db" 2>/dev/null; then
            local ipy_count
            ipy_count=$(sqlite3 "$temp_db" "SELECT COUNT(*) FROM history;" 2>/dev/null)
            emit_finding "$mod" "info" "iPython history: $ipy_count entries" "" "T1552.003"

            # Look for interesting code
            local sensitive_ipy
            sensitive_ipy=$(sqlite3 "$temp_db" "SELECT source FROM history WHERE source LIKE '%password%' OR source LIKE '%secret%' OR source LIKE '%token%' LIMIT 5;" 2>/dev/null)
            [ -n "$sensitive_ipy" ] && emit_finding "$mod" "high" "Sensitive entries in iPython history" "$sensitive_ipy" "T1552.003"
            rm -f "$temp_db"
        fi
    fi

    # --- Atuin (modern shell history tool) ---
    if [ -f "$HOME/.local/share/atuin/history.db" ]; then
        emit_finding "$mod" "info" "Atuin shell history database found" "~/.local/share/atuin/history.db" "T1552.003"
    fi

    return 0
}
