# BashBelt 🔍

A comprehensive macOS reconnaissance tool for security professionals. Inspired by [SwiftBelt](https://github.com/cedowens/SwiftBelt), BashBelt is rewritten in Bash for better portability and ease of use during macOS security assessments and penetration tests.

## Features

BashBelt performs a wide variety of checks to gather valuable information from macOS systems:

- 🛡️ Security tool detection (EDR, AV, monitoring)
- 🔐 Permissions analysis (TCC, Full Disk Access)
- 👤 User account enumeration
- 🌐 Browser history and bookmark extraction
- 📝 Clipboard content analysis
- 🔑 Credential hunting (SSH, AWS, Azure, GCP)
- 🕸️ Network configuration inspection
- 🚀 Running application analysis
- 📱 iCloud and Apple ID information
- 💾 Persistence mechanism detection
- 📊 System information gathering

## Usage

```bash
# Run all reconnaissance modules
./bashbelt.sh

# Run specific modules
./bashbelt.sh credentials keychain browser_history

# View help information
./bashbelt.sh --help

# List all available modules
./bashbelt.sh --list-modules
```

## Available Modules

| Module Name | Description |
|-------------|-------------|
| `fda` | Check Full Disk Access permissions |
| `security_tools` | Detect security, EDR, and monitoring tools |
| `system_info` | Gather system information (OS version, hardware, networks) |
| `screen_lock` | Check if screen is currently locked |
| `running_apps` | List all running applications |
| `tcc_accessibility` | Check TCC accessibility permissions |
| `tcc_permissions` | Extract detailed TCC permissions (camera, mic, screen recording) |
| `local_users` | List local user accounts |
| `browser_history` | Extract browser history (Safari, Chrome, Firefox) |
| `chrome_bookmarks` | Extract Chrome bookmarks |
| `chrome_usernames` | Extract saved usernames from Chrome |
| `clipboard_history` | Dump clipboard contents and history |
| `credentials` | Search for SSH, AWS, Azure, GCP credentials |
| `keychain` | Extract credentials from macOS Keychain |
| `unsaved_textedit_docs` | Find unsaved TextEdit documents |
| `sticky_notes` | Extract Sticky Notes content (modern) |
| `stickies` | Extract Stickies content (legacy) |
| `shell_history` | Extract command history from shells |
| `slack_data` | Extract Slack workspace data |
| `persistence` | Identify persistence mechanisms |
| `adv_persistence` | Check for advanced persistence mechanisms |
| `universal_access_auth` | Check universal access authorization settings |
| `jupyter_history` | Extract command history from Jupyter/iPython |
| `adv_domain_mdm` | Detailed Active Directory and MDM checks |
| `icloud_apple_id` | Check for iCloud and Apple ID information |
| `usb_devices` | USB and external device reconnaissance |
| `sudo_users` | Check users with sudo access |
| `crash_logs` | Look for security-related crash logs |
| `recent_file_access` | Check recent file access via macOS Unified Logging |
| `sip` | Check System Integrity Protection (SIP) status |

## Output

Results from all checks are saved to a timestamped directory:
```
./bashbelt_results_YYYYMMDD_HHMMSS/logs/
```

Each module creates its own log file for easy reference and reporting.

## Slack Session Hijacking

For penetration testers who discover Slack data, the tool provides guidance on how to use the extracted files:

1. Install a new instance of Slack (but don't sign in)
2. Close Slack and replace the automatically created `slack-workspaces` and `Cookies` files with the ones downloaded from the target
3. Start Slack - you should now have access to the target's workspaces

## Requirements

- macOS 10.13 (High Sierra) or newer
- Bash shell
- Administrative access for some checks
- Full Disk Access permissions for maximum information gathering

