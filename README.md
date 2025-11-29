# incident-response-triage-tool

Lightweight Linux triage helper that gathers key diagnostics during an incident and organizes them into a timestamped folder for fast review. It is meant for educational or preparatory triage, not as a full defensive acquisition suite.

## Project Structure
```
incident-response-triage-tool/
  ├─ triage_tool.py           # main script
  ├─ config_example.json      # optional: which artifacts to collect
  ├─ sample_output/           # example of collected files
  │    ├─ system_info.txt
  │    ├─ users_and_logins.txt
  │    ├─ process_list.txt
  │    ├─ network_info.txt
  │    └─ logs/
  ├─ README.md
  └─ LICENSE
```

## What it collects
- System metadata (hostname, platform/kernel, uptime, disk usage)
- User-related data (`/etc/passwd`, `who`, `last`)
- Running processes (`ps aux`)
- Network state (`ss`/`netstat`, routing, ARP)
- Logs (auth/syslog/messages, dpkg, other `/var/log/*.log` where practical)

## Installation
1. Clone this repository:
   ```bash
   git clone https://github.com/Neder-h/incident-response-triage-tool.git
   cd incident-response-triage-tool
   ```
2. Ensure Python 3 is available on the Linux host (Debian/Ubuntu tested).

## Usage
```bash
python3 triage_tool.py
python3 triage_tool.py --mode full --output ./triage_output
python3 triage_tool.py --mode quick --no-zip
python3 triage_tool.py --config config_example.json
```

Example console output:
```text
Linux Incident Response Triage Tool (for educational use)
[+] Created triage directory at /tmp/triage_2025-11-29_18-30-00
[+] Collected system info
[+] Collected process list
[+] Collected network information
[+] Collected users and login information
[+] Collected logs (mode: quick)
[+] Packaged triage directory into /tmp/triage_2025-11-29_18-30-00.zip
```

## Limitations
This script is a quick triage helper; it does not replace a full forensic acquisition process. Use it only when you need a rapid snapshot of common artifacts and ensure you have the proper authorization before running it.

## How this relates to incident response
Automating data collection demonstrates practical IR automation skills, an understanding of valuable artifacts (system info, process list, network map, logs), and the ability to structure those artifacts for downstream analysis or handoff.

## Future improvements
- Support Windows or macOS collection
- Remote collection over SSH or orchestration platforms
- Hash calculation of collected files for integrity verification
- Uploading or pushing artifacts to evidence lockers or SIEM integrations

## License
MIT License - see [LICENSE](LICENSE) for details.