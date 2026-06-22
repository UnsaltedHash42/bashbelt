#!/bin/bash
# Module: cloud
MODULE_NAME="cloud"
MODULE_DESCRIPTION="Cloud provider configs, Terraform, Kubernetes, container registries"
MODULE_MITRE_TECHNIQUES="T1552.001,T1580"

module_run() {
    local mod="$MODULE_NAME"

    # --- AWS ---
    if [ -d "$HOME/.aws" ]; then
        local aws_profiles
        aws_profiles=$(grep '^\[' "$HOME/.aws/credentials" 2>/dev/null | tr -d '[]' | tr '\n' ', ' | sed 's/,$//')
        if [ -n "$aws_profiles" ]; then
            emit_finding "$mod" "high" "AWS credential profiles: $aws_profiles" "~/.aws/credentials" "T1552.001"
        fi

        local aws_config_profiles
        aws_config_profiles=$(grep '^\[' "$HOME/.aws/config" 2>/dev/null | tr -d '[]' | sed 's/profile //' | tr '\n' ', ' | sed 's/,$//')
        [ -n "$aws_config_profiles" ] && emit_finding "$mod" "info" "AWS config profiles: $aws_config_profiles" "" "T1580"

        # SSO cache
        if [ -d "$HOME/.aws/sso/cache" ]; then
            local sso_files
            sso_files=$(find "$HOME/.aws/sso/cache" -name "*.json" -type f 2>/dev/null | wc -l | tr -d ' ')
            [ "$sso_files" -gt 0 ] && emit_finding "$mod" "medium" "AWS SSO cache tokens ($sso_files)" "" "T1552.001"
        fi
    fi

    # --- GCP ---
    if [ -d "$HOME/.config/gcloud" ]; then
        local gcp_account
        gcp_account=$(cat "$HOME/.config/gcloud/properties" 2>/dev/null | grep "^account" | awk -F= '{print $2}' | tr -d ' ')
        [ -n "$gcp_account" ] && emit_finding "$mod" "medium" "GCP active account: $gcp_account" "" "T1580"

        local svc_keys
        svc_keys=$(find "$HOME/.config/gcloud" -name "*.json" -type f 2>/dev/null | wc -l | tr -d ' ')
        [ "$svc_keys" -gt 0 ] && emit_finding "$mod" "high" "GCP service account keys ($svc_keys)" "" "T1552.001"
    fi

    # --- Azure ---
    if [ -d "$HOME/.azure" ]; then
        [ -f "$HOME/.azure/accessTokens.json" ] && emit_finding "$mod" "critical" "Azure access tokens on disk" "~/.azure/accessTokens.json" "T1552.001"
        [ -f "$HOME/.azure/azureProfile.json" ] && emit_finding "$mod" "medium" "Azure profile found" "~/.azure/azureProfile.json" "T1580"
    fi

    # --- Terraform ---
    local tf_states
    tf_states=$(find "$HOME" -maxdepth 4 -name "terraform.tfstate" -type f 2>/dev/null | head -5)
    if [ -n "$tf_states" ]; then
        emit_finding "$mod" "high" "Terraform state files (may contain secrets)" "$tf_states" "T1552.001"
    fi

    # tfvars
    local tf_vars
    tf_vars=$(find "$HOME" -maxdepth 4 -name "*.tfvars" -type f 2>/dev/null | head -5)
    [ -n "$tf_vars" ] && emit_finding "$mod" "medium" "Terraform variable files" "$tf_vars" "T1552.001"

    # --- Kubernetes ---
    if [ -f "$HOME/.kube/config" ]; then
        local contexts
        contexts=$(grep "name:" "$HOME/.kube/config" 2>/dev/null | grep -v "#" | sed 's/.*name: //' | tr '\n' ', ' | sed 's/,$//')
        emit_finding "$mod" "high" "Kubernetes config (contexts: $contexts)" "~/.kube/config" "T1552.001"
    fi

    # --- DigitalOcean ---
    if [ -f "$HOME/.config/doctl/config.yaml" ]; then
        emit_finding "$mod" "medium" "DigitalOcean CLI config" "~/.config/doctl/config.yaml" "T1552.001"
    fi

    # --- Heroku / .netrc ---
    if [ -f "$HOME/.netrc" ]; then
        local heroku_entry
        heroku_entry=$(grep -A2 "api.heroku.com" "$HOME/.netrc" 2>/dev/null)
        [ -n "$heroku_entry" ] && emit_finding "$mod" "medium" "Heroku credentials in .netrc" "" "T1552.001"
    fi

    # --- GitHub CLI ---
    if [ -f "$HOME/.config/gh/hosts.yml" ]; then
        emit_finding "$mod" "medium" "GitHub CLI authenticated" "~/.config/gh/hosts.yml" "T1552.001"
    fi

    # --- Vercel ---
    if [ -f "$HOME/.vercel/auth.json" ]; then
        emit_finding "$mod" "medium" "Vercel auth token" "~/.vercel/auth.json" "T1552.001"
    fi

    # --- Fly.io ---
    if [ -f "$HOME/.fly/config.yml" ]; then
        emit_finding "$mod" "medium" "Fly.io config" "~/.fly/config.yml" "T1552.001"
    fi

    # --- npm token ---
    if [ -f "$HOME/.npmrc" ]; then
        if grep -q "//registry" "$HOME/.npmrc" 2>/dev/null; then
            emit_finding "$mod" "medium" "npm registry token" "~/.npmrc" "T1552.001"
        fi
    fi

    return 0
}
