```
 ____            _     ____       _ _
| __ )  __ _ ___| |__ | __ )  ___| | |_
|  _ \ / _` / __| '_ \|  _ \ / _ \ | __|
| |_) | (_| \__ \ | | | |_) |  __/ | |_
|____/ \__,_|___/_| |_|____/ \___|_|\__|

     ╔══════════════════════════════════════════╗
     ║  macOS Recon for Purple Team Engagements ║
     ║  ─────────────────────────────────────── ║
     ║  18 modules │ 24 MITRE techniques        ║
     ║  JSON/HTML reports │ Zero dependencies    ║
     ╚══════════════════════════════════════════╝
```

# BashBelt

A modular macOS reconnaissance framework for authorized purple team engagements. Gathers host intelligence across 18 modules covering credentials, persistence, security posture, network, cloud configs, and more — with MITRE ATT&CK mapping and structured reporting.

Inspired by [SwiftBelt](https://github.com/cedowens/SwiftBelt), rebuilt from scratch in Bash for portability and stealth.

## Why BashBelt?

- **Zero dependencies** — uses only macOS-shipped tools (bash, sqlite3, defaults, security, system_profiler, etc.)
- **Non-interactive by default** — never prompts for credentials unless you pass `--privileged`
- **Structured output** — JSON reports ready for SIEM ingestion, HTML for human review
- **MITRE ATT&CK mapped** — every finding tagged with technique IDs
- **Plugin architecture** — drop a `.sh` file in `modules/` to add a new check
- **Diff mode** — compare scans over time to detect changes

## Quick Start

```bash
# Clone
git clone https://github.com/UnsaltedHash42/bashbelt.git
cd bashbelt

# Run everything
./bashbelt.sh

# Run with JSON report + MITRE annotations
./bashbelt.sh --json --mitre

# Run specific modules only
./bashbelt.sh credentials cloud persistence

# Full scan with HTML report
./bashbelt.sh --json --html --mitre
```

## Modules

| Module | Description | MITRE Techniques |
|--------|-------------|-----------------|
| `system_info` | Hostname, OS, hardware, IPs, Wi-Fi, AD binding, screen lock | T1082, T1016, T1033 |
| `security_posture` | SIP, Gatekeeper, FileVault, firewall, SSH/ARD, XProtect | T1518, T1082, T1562.001 |
| `security_tools` | Detect 26+ EDR/AV products (CrowdStrike, SentinelOne, Carbon Black, etc.) | T1518.001 |
| `tcc_permissions` | Full Disk Access, screen capture, accessibility, camera/mic grants | T1069, T1082 |
| `local_users` | User accounts, admin group, sudoers, login history | T1087, T1033, T1069 |
| `credentials` | SSH keys, AWS/GCP/Azure creds, kubeconfig, GitHub CLI, .netrc | T1552.001, T1555 |
| `cloud` | Terraform state, SSO tokens, DigitalOcean, Heroku, Vercel, npm tokens | T1552.001, T1580 |
| `persistence` | LaunchAgents/Daemons, cron, login hooks, BTM items, hidden executables | T1543, T1547, T1053 |
| `network` | Listening ports, established connections, DNS, VPN, SMB shares, proxy | T1049, T1016, T1046 |
| `installed_apps` | Applications, kernel/system extensions, CA certificates | T1518, T1547.006, T1553.004 |
| `developer_tools` | Homebrew, Docker, Xcode, Python/Node/Go/Rust, git config | T1592.002, T1518 |
| `browser` | Safari/Chrome/Firefox history, saved logins, cookies, bookmarks | T1217, T1539, T1552.001 |
| `shell_history` | Bash/Zsh/Fish history with sensitive command detection, iPython | T1552.003 |
| `slack_data` | Slack workspaces, cookies (session hijack), Teams/Discord presence | T1539, T1119 |
| `user_activity` | Clipboard, Airdrop config, Bluetooth devices, recent documents | T1119, T1005 |
| `usb_devices` | Connected USB/Thunderbolt devices, external volumes | T1082, T1005 |
| `icloud` | iCloud account, Find My Mac, iCloud Drive, Keychain sync | T1082, T1552.001 |
| `mdm_domain` | AD binding, Jamf/Intune/Workspace ONE/Kandji, configuration profiles | T1082, T1069, T1518 |

## Output

Results are saved to a timestamped directory:

```
bashbelt_results_20260622_143000/
├── logs/
│   ├── system_info.log        # Human-readable per-module logs
│   ├── system_info.json       # Per-module JSON findings
│   ├── credentials.log
│   ├── credentials.json
│   └── ...
├── report.json                # Consolidated JSON (--json)
└── report.html                # Self-contained HTML report (--html)
```

### JSON Report Structure

```json
{
  "meta": {
    "tool": "BashBelt",
    "version": "1.0",
    "hostname": "workstation.local",
    "macos_version": "14.5",
    "timestamp": "2026-06-22T14:30:00Z",
    "execution_time_seconds": 32,
    "modules_run": 18,
    "total_findings": 72
  },
  "findings": [
    {
      "module": "credentials",
      "severity": "high",
      "title": "AWS credential profiles: default, prod",
      "details": "~/.aws/credentials",
      "mitre_technique": "T1552.001"
    }
  ],
  "module_stats": [...]
}
```

## Options

```
./bashbelt.sh [OPTIONS] [MODULE ...]

OPTIONS
  -h, --help           Show help
  --version            Show version
  --list-modules       List available modules
  --quiet              Suppress console output (logs still saved)
  --no-color           Disable ANSI color codes
  --privileged         Enable checks that may trigger auth prompts
  --json               Generate consolidated JSON report
  --html               Generate HTML report
  --mitre              Annotate findings with MITRE ATT&CK technique IDs
  --diff <file>        Compare against a baseline JSON report
  --output-dir <dir>   Custom output directory
```

## Diff Mode

Compare the current scan against a previous baseline to detect drift:

```bash
# First scan
./bashbelt.sh --json --output-dir baseline

# Later scan + diff
./bashbelt.sh --json --diff baseline/report.json
```

Output shows NEW and REMOVED findings between runs.

## The `--privileged` Flag

By default, BashBelt never triggers authentication prompts. Some checks that require elevated access are skipped unless you explicitly opt in:

| Check | Why it needs `--privileged` |
|-------|---------------------------|
| `sudo -n -l` probe | Can trigger macOS TouchID dialog |
| Certificate store enumeration | Can trigger keychain unlock prompt |

Without `--privileged`, these checks report "skipped" in the output. All other checks run silently without any user interaction.

## Adding Custom Modules

Drop a new `.sh` file in `modules/`:

```bash
#!/bin/bash
MODULE_NAME="my_check"
MODULE_DESCRIPTION="What this module does"
MODULE_MITRE_TECHNIQUES="T1082"

module_run() {
    local mod="$MODULE_NAME"

    # Use emit_finding for actual findings
    emit_finding "$mod" "high" "Something bad found" "details here" "T1082"

    # Use emit_info for informational output
    emit_info "$mod" "Some context"

    # Use emit_error for failures
    emit_error "$mod" "Could not access X"

    return 0  # 0=success, 1=partial, 2=skipped
}
```

The module is automatically discovered and available by name.

## Architecture

```
bashbelt/
├── bashbelt.sh              # Orchestrator — CLI parsing, module discovery, execution
├── lib/
│   ├── core.sh              # Logging, finding emission, module runner, timing
│   ├── json.sh              # Pure-bash JSON builder (no jq needed)
│   ├── mitre.sh             # ATT&CK technique/tactic lookup database
│   └── report.sh            # Summary, HTML report, diff engine
└── modules/
    ├── system_info.sh       # Each module is self-contained
    ├── credentials.sh       # Defines MODULE_NAME, MODULE_DESCRIPTION,
    ├── persistence.sh       #   MODULE_MITRE_TECHNIQUES, and module_run()
    └── ...
```

## Requirements

- macOS 12+ (Monterey or later; degrades gracefully on older)
- Bash 3.2+ (ships with macOS)
- No external tools, no brew packages, no Python
- Full Disk Access for maximum coverage (optional — degrades gracefully)

## Use Cases

- **Red Team** — Post-exploitation host survey, credential harvesting, persistence discovery
- **Blue Team** — Baseline host state, detect anomalous persistence or leaked credentials
- **Purple Team** — Validate detection coverage against MITRE ATT&CK techniques
- **Compliance** — Verify FileVault, SIP, Gatekeeper, firewall status across fleet

## Legal

This tool is intended for **authorized security assessments only**. Ensure you have written permission before running on any system you do not own. Unauthorized use may violate local laws.

## Credits

- Inspired by [SwiftBelt](https://github.com/cedowens/SwiftBelt) by Cedric Owens
- MITRE ATT&CK framework by [MITRE](https://attack.mitre.org/)

## License

MIT
