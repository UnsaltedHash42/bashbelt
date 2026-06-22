#!/bin/bash
# Module: developer_tools
MODULE_NAME="developer_tools"
MODULE_DESCRIPTION="Dev tools, package managers, Docker, Xcode, SDKs"
MODULE_MITRE_TECHNIQUES="T1592.002,T1518"

module_run() {
    local mod="$MODULE_NAME"

    # --- Xcode ---
    local xcode_path
    xcode_path=$(xcode-select -p 2>/dev/null)
    if [ -n "$xcode_path" ]; then
        emit_finding "$mod" "info" "Xcode CLI tools: $xcode_path" "" "T1592.002"
        local xcode_ver
        xcode_ver=$(xcodebuild -version 2>/dev/null | head -1)
        [ -n "$xcode_ver" ] && emit_info "$mod" "$xcode_ver"
    fi

    # --- Homebrew ---
    if command -v brew > /dev/null 2>&1; then
        local brew_prefix
        brew_prefix=$(brew --prefix 2>/dev/null)
        emit_finding "$mod" "info" "Homebrew installed at $brew_prefix" "" "T1518"

        # Security-relevant packages
        local sec_pkgs
        sec_pkgs=$(brew list 2>/dev/null | grep -iE '(nmap|wireshark|john|hashcat|hydra|sqlmap|nikto|gobuster|ffuf|burp|metasploit|radare|ghidra|volatility)')
        [ -n "$sec_pkgs" ] && emit_finding "$mod" "low" "Security tools via Homebrew" "$sec_pkgs" "T1592.002"
    fi

    # --- Docker ---
    if command -v docker > /dev/null 2>&1; then
        local docker_info
        docker_info=$(docker info 2>/dev/null | grep -E "Server Version|Containers|Images" | tr '\n' ', ' | sed 's/,$//')
        if [ -n "$docker_info" ]; then
            emit_finding "$mod" "info" "Docker installed" "$docker_info" "T1518"
        else
            emit_finding "$mod" "info" "Docker CLI present (daemon may not be running)" "" "T1518"
        fi

        # Running containers
        local running
        running=$(docker ps --format '{{.Names}} ({{.Image}})' 2>/dev/null)
        [ -n "$running" ] && emit_finding "$mod" "low" "Running Docker containers" "$running" "T1518"
    fi

    # --- Python ---
    local python_bin
    for python_bin in python3 python; do
        if command -v "$python_bin" > /dev/null 2>&1; then
            local pyver
            pyver=$($python_bin --version 2>&1)
            emit_info "$mod" "$pyver at $(which $python_bin)"
            break
        fi
    done

    # Pip packages (just count)
    if command -v pip3 > /dev/null 2>&1; then
        local pip_count
        pip_count=$(pip3 list 2>/dev/null | tail -n +3 | wc -l | tr -d ' ')
        [ "$pip_count" -gt 0 ] && emit_info "$mod" "pip3 packages: $pip_count"
    fi

    # --- Node.js ---
    if command -v node > /dev/null 2>&1; then
        emit_info "$mod" "Node.js $(node --version 2>/dev/null)"
        local npm_global
        npm_global=$(npm list -g --depth=0 2>/dev/null | grep -v "npm@" | tail -n +2 | wc -l | tr -d ' ')
        [ "$npm_global" -gt 0 ] && emit_info "$mod" "Global npm packages: $npm_global"
    fi

    # --- Ruby ---
    if command -v ruby > /dev/null 2>&1; then
        emit_info "$mod" "Ruby $(ruby --version 2>/dev/null | awk '{print $2}')"
    fi

    # --- Go ---
    if command -v go > /dev/null 2>&1; then
        emit_info "$mod" "Go $(go version 2>/dev/null | awk '{print $3}')"
    fi

    # --- Rust ---
    if command -v rustc > /dev/null 2>&1; then
        emit_info "$mod" "Rust $(rustc --version 2>/dev/null | awk '{print $2}')"
    fi

    # --- Git config (global) ---
    if [ -f "$HOME/.gitconfig" ]; then
        local git_email
        git_email=$(git config --global user.email 2>/dev/null)
        [ -n "$git_email" ] && emit_finding "$mod" "info" "Git user: $git_email" "" "T1592.002"
    fi

    return 0
}
