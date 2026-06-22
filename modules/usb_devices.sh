#!/bin/bash
# Module: usb_devices
MODULE_NAME="usb_devices"
MODULE_DESCRIPTION="USB devices, external drives, mounted volumes"
MODULE_MITRE_TECHNIQUES="T1082,T1005"

module_run() {
    local mod="$MODULE_NAME"

    # --- Connected USB devices (non-Apple) ---
    local usb_info
    usb_info=$(system_profiler SPUSBDataType 2>/dev/null | grep -B2 -A5 "Product ID" | grep -v "Apple Inc." | grep -E "Product ID|Vendor ID|Manufacturer|Serial Number|Speed" | head -30)
    if [ -n "$usb_info" ]; then
        local usb_count
        usb_count=$(echo "$usb_info" | grep -c "Product ID")
        emit_finding "$mod" "info" "USB devices detected ($usb_count non-Apple)" "$usb_info" "T1082"
    fi

    # --- Currently mounted external volumes ---
    local ext_volumes
    ext_volumes=$(mount 2>/dev/null | grep "/Volumes/" | awk '{print $1, $3}')
    if [ -n "$ext_volumes" ]; then
        emit_finding "$mod" "info" "External volumes mounted" "$ext_volumes" "T1005"
    fi

    # --- Disk information ---
    local disks
    disks=$(diskutil list 2>/dev/null | grep -E "^/dev/|external")
    [ -n "$disks" ] && emit_info "$mod" "Disks: $disks"

    # --- Thunderbolt devices ---
    local tbolt
    tbolt=$(system_profiler SPThunderboltDataType 2>/dev/null | grep -E "Device Name|Vendor Name" | head -10)
    [ -n "$tbolt" ] && emit_finding "$mod" "info" "Thunderbolt devices" "$tbolt" "T1082"

    return 0
}
