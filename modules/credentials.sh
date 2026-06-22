#!/bin/bash
# Module: credentials
MODULE_NAME="credentials"
MODULE_DESCRIPTION="SSH keys, cloud credentials, tokens, keychain info"
MODULE_MITRE_TECHNIQUES="T1552.001,T1555,T1555.001"

module_run() {
    local mod="$MODULE_NAME"

    # --- SSH Keys ---
    if [ -d "$HOME/.ssh" ]; then
        local key_files
        key_files=$(find "$HOME/.ssh" -type f -name "id_*" ! -name "*.pub" 2>/dev/null)
        if [ -n "$key_files" ]; then
            local count
            count=$(echo "$key_files" | wc -l | tr -d ' ')
            emit_finding "$mod" "high" "SSH private keys found ($count)" "$key_files" "T1552.001"
        fi

        if [ -f "$HOME/.ssh/config" ]; then
            local hosts
            hosts=$(grep -i "^Host " "$HOME/.ssh/config" 2>/dev/null | awk '{print $2}' | tr '\n' ', ' | sed 's/,$//')
            emit_finding "$mod" "medium" "SSH config with hosts" "$hosts" "T1552.001"
        fi

        if [ -f "$HOME/.ssh/authorized_keys" ]; then
            local ak_count
            ak_count=$(wc -l < "$HOME/.ssh/authorized_keys" | tr -d ' ')
            emit_finding "$mod" "medium" "authorized_keys present ($ak_count keys)" "" "T1098.004"
        fi
    fi

    # --- AWS ---
    if [ -d "$HOME/.aws" ]; then
        emit_finding "$mod" "high" "AWS credentials directory found" "~/.aws/" "T1552.001"
        if [ -f "$HOME/.aws/credentials" ]; then
            local profiles
            profiles=$(grep '^\[' "$HOME/.aws/credentials" 2>/dev/null | tr -d '[]' | tr '\n' ', ' | sed 's/,$//')
            emit_finding "$mod" "high" "AWS credential profiles" "$profiles" "T1552.001"
        fi
    fi

    # --- GCP ---
    if [ -f "$HOME/.config/gcloud/credentials.db" ]; then
        emit_finding "$mod" "high" "GCP credentials database found" "~/.config/gcloud/credentials.db" "T1552.001"
    fi
    if [ -d "$HOME/.config/gcloud" ]; then
        local gcp_accounts
        gcp_accounts=$(find "$HOME/.config/gcloud" -name "*.json" -type f 2>/dev/null | wc -l | tr -d ' ')
        [ "$gcp_accounts" -gt 0 ] && emit_finding "$mod" "high" "GCP service account keys ($gcp_accounts files)" "~/.config/gcloud/" "T1552.001"
    fi

    # --- Azure ---
    if [ -d "$HOME/.azure" ]; then
        emit_finding "$mod" "high" "Azure credentials directory found" "~/.azure/" "T1552.001"
        [ -f "$HOME/.azure/accessTokens.json" ] && emit_finding "$mod" "critical" "Azure access tokens file" "~/.azure/accessTokens.json" "T1552.001"
    fi

    # --- Terraform ---
    local tf_files
    tf_files=$(find "$HOME" -maxdepth 3 -name "terraform.tfstate" -type f 2>/dev/null | head -5)
    if [ -n "$tf_files" ]; then
        emit_finding "$mod" "high" "Terraform state files found" "$tf_files" "T1552.001"
    fi

    # --- Kubernetes ---
    if [ -f "$HOME/.kube/config" ]; then
        local kube_contexts
        kube_contexts=$(grep -c "^- context:" "$HOME/.kube/config" 2>/dev/null || echo 0)
        emit_finding "$mod" "high" "Kubernetes config found ($kube_contexts contexts)" "~/.kube/config" "T1552.001"
    fi

    # --- GitHub CLI ---
    if [ -f "$HOME/.config/gh/hosts.yml" ]; then
        emit_finding "$mod" "medium" "GitHub CLI token found" "~/.config/gh/hosts.yml" "T1552.001"
    fi

    # --- DigitalOcean ---
    if [ -f "$HOME/.config/doctl/config.yaml" ]; then
        emit_finding "$mod" "medium" "DigitalOcean CLI config found" "~/.config/doctl/config.yaml" "T1552.001"
    fi

    # --- Heroku / .netrc ---
    if [ -f "$HOME/.netrc" ]; then
        local netrc_entries
        netrc_entries=$(grep -c "^machine" "$HOME/.netrc" 2>/dev/null || echo 0)
        emit_finding "$mod" "medium" ".netrc with $netrc_entries entries" "May contain plaintext passwords" "T1552.001"
    fi

    # --- Keychain listing ---
    local keychains
    keychains=$(security list-keychains 2>/dev/null | sed 's/"//g' | tr '\n' ', ' | sed 's/,$//')
    if [ -n "$keychains" ]; then
        emit_finding "$mod" "info" "Available keychains" "$keychains" "T1555.001"
    fi

    return 0
}
