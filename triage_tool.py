#!/usr/bin/env python3
"""Lightweight Linux triage helper; not a full forensic suite.

Use only with appropriate legal and organizational authorization.
"""

from argparse import ArgumentParser
from collections import deque
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Optional
import json
import platform
import shutil
import socket
import subprocess
import sys
import zipfile


DEFAULT_CONFIG: dict[str, Any] = {
    "collectors": {
        "system_info": True,
        "users_and_logins": True,
        "process_list": True,
        "network_info": True,
        "logs": True,
    },
    "logs": {
        "lines_to_tail": 500,
        "max_file_size_bytes": 5 * 1024 * 1024,
    },
}


def _load_config(config_path: Optional[Path]) -> dict[str, Any]:
    """Load config from JSON file or return defaults."""
    if config_path is None or not config_path.exists():
        return DEFAULT_CONFIG
    try:
        with config_path.open("r", encoding="utf-8") as handle:
            user_config = json.load(handle)
        merged = DEFAULT_CONFIG.copy()
        if "collectors" in user_config:
            merged["collectors"] = {**DEFAULT_CONFIG["collectors"], **user_config["collectors"]}
        if "logs" in user_config:
            merged["logs"] = {**DEFAULT_CONFIG["logs"], **user_config["logs"]}
        return merged
    except Exception as exc:
        print(f"[!] Failed to load config: {exc}", file=sys.stderr)
        return DEFAULT_CONFIG


def _run_command(cmd: list[str]) -> str:
    """Run a command and return stdout, or an error message."""
    try:
        result = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=True,
        )
        return result.stdout.strip()
    except subprocess.CalledProcessError as exc:
        stderr = exc.stderr.strip()
        return f"[command failed: {' '.join(cmd)}] {stderr or exc}"
    except FileNotFoundError as exc:
        return f"[command missing: {cmd[0]}] {exc}"


def collect_system_info(output_dir: Path) -> None:
    "Gather basic system metadata and write it to disk."
    target = output_dir / "system_info.txt"
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        hostname = socket.gethostname()
    except Exception as exc:
        hostname = f"error getting hostname: {exc}"
    try:
        os_platform = platform.platform()
    except Exception as exc:
        os_platform = f"error getting platform: {exc}"
    try:
        kernel = platform.release()
    except Exception as exc:
        kernel = f"error getting kernel release: {exc}"
    now = datetime.now().astimezone()
    try:
        with open("/proc/uptime", "r", encoding="utf-8") as uptime_file:
            uptime_seconds = float(uptime_file.read().split()[0])
            uptime_duration = timedelta(seconds=int(uptime_seconds))
            uptime = str(uptime_duration)
    except Exception as exc:
        uptime = f"error reading /proc/uptime: {exc}"
    disk_info = _run_command(["df", "-h"])

    with target.open("w", encoding="utf-8") as handle:
        handle.write("System Information\n")
        handle.write("======================\n")
        handle.write(f"Hostname: {hostname}\n")
        handle.write(f"OS Platform: {os_platform}\n")
        handle.write(f"Kernel: {kernel}\n")
        handle.write(f"Current Time: {now.isoformat()}\n")
        handle.write(f"Uptime: {uptime}\n\n")
        handle.write("Disk Usage (df -h)\n")
        handle.write("-------------------\n")
        handle.write(f"{disk_info}\n")

    print("[+] Collected system info")


def collect_users_and_logins(output_dir: Path) -> None:
    "Capture currently logged in users and related records."
    target = output_dir / "users_and_logins.txt"
    target.parent.mkdir(parents=True, exist_ok=True)
    def _sanitize_passwd_entry(line: str) -> str:
        parts = line.split(":")
        if len(parts) < 2:
            return line
        sanitized = [parts[0], "x"]
        if len(parts) > 2:
            sanitized.extend(parts[2:])
        return ":".join(sanitized)

    try:
        with open("/etc/passwd", "r", encoding="utf-8") as passwd_file:
            users = []
            for raw_line in passwd_file:
                entry = raw_line.strip()
                if not entry or entry.startswith("#"):
                    continue
                users.append(_sanitize_passwd_entry(entry))
            local_users = "\n".join(users) if users else "[no users parsed from /etc/passwd]"
    except Exception as exc:
        local_users = f"[failed to read /etc/passwd] {exc}"

    current_logged_in = _run_command(["who"])
    recent_logins = _run_command(["last", "-n", "20"])

    with target.open("w", encoding="utf-8") as handle:
        handle.write("=== Local Users (/etc/passwd) ===\n")
        handle.write(f"{local_users}\n\n")
        handle.write("=== Current Logged-in Users (who) ===\n")
        handle.write(f"{current_logged_in}\n\n")
        handle.write("=== Recent Logins (last -n 20) ===\n")
        handle.write(f"{recent_logins}\n")

    print("[+] Collected users and login information")


def collect_process_list(output_dir: Path) -> None:
    "Record running processes by grabbing ps aux output."
    target = output_dir / "process_list.txt"
    target.parent.mkdir(parents=True, exist_ok=True)
    output = _run_command(["ps", "aux"])
    with target.open("w", encoding="utf-8") as handle:
        handle.write("=== Process List (ps aux) ===\n")
        handle.write(f"{output}\n")
    print("[+] Collected process list")


def collect_network_info(output_dir: Path) -> None:
    "Collect socket and connection state for triage."
    target = output_dir / "network_info.txt"
    target.parent.mkdir(parents=True, exist_ok=True)

    def _section(cmd_desc: str, cmd: list[str], fallback: Optional[list[str]] = None) -> tuple[str, str]:
        available_cmd = cmd
        if shutil.which(cmd[0]) is None and fallback:
            available_cmd = fallback
        header = f"=== {cmd_desc} ({' '.join(available_cmd)}) ==="
        output = _run_command(available_cmd)
        return header, output

    listen_cmd = ["ss", "-tulnp"]
    listen_fallback = ["netstat", "-tulnp"]
    listen_header, listen_output = _section("Listening Ports & Connections", listen_cmd, listen_fallback)

    route_cmd = ["ip", "route"]
    route_fallback = ["route", "-n"]
    route_header, route_output = _section("Routing Table", route_cmd, route_fallback)

    arp_cmd = ["ip", "neigh"]
    arp_fallback = ["arp", "-n"]
    arp_header, arp_output = _section("ARP Table", arp_cmd, arp_fallback)

    with target.open("w", encoding="utf-8") as handle:
        handle.write(f"{listen_header}\n{listen_output}\n\n")
        handle.write(f"{route_header}\n{route_output}\n\n")
        handle.write(f"{arp_header}\n{arp_output}\n")

    print("[+] Collected network information")


def collect_logs(output_dir: Path, mode: str, config: Optional[dict[str, Any]] = None) -> None:
    "Dump the targeted log artifacts based on mode."
    log_dir = output_dir / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_config = (config or {}).get("logs", {})
    lines_to_tail = log_config.get("lines_to_tail", 500)
    max_size = log_config.get("max_file_size_bytes", 5 * 1024 * 1024)

    def _capture(src: Path) -> None:
        dest = log_dir / src.name
        if not src.exists():
            dest.write_text(f"{src} not found on host\n", encoding="utf-8")
            return
        try:
            size = src.stat().st_size
        except Exception as exc:
            dest.write_text(f"error checking size of {src}: {exc}\n", encoding="utf-8")
            return
        if size > max_size:
            dest.write_text(
                f"{src} is {size} bytes (bigger than {max_size}); capture skipped to avoid large dumps\n",
                encoding="utf-8",
            )
            return
        try:
            with src.open("r", encoding="utf-8", errors="replace") as handle:
                tail_lines = deque(handle, maxlen=lines_to_tail)
        except Exception as exc:
            dest.write_text(f"error reading {src}: {exc}\n", encoding="utf-8")
            return
        body = "".join(tail_lines)
        if not body:
            body = "[no data captured]\n"
        header = f"=== Last {lines_to_tail} lines of {src} ===\n"
        dest.write_text(f"{header}{body}\n", encoding="utf-8")

    base_logs = [Path("/var/log/auth.log")]
    syslog_path = Path("/var/log/syslog")
    messages_path = Path("/var/log/messages")
    if syslog_path.exists():
        base_logs.append(syslog_path)
    else:
        base_logs.append(messages_path)

    all_targets = list(base_logs)
    if mode == "full":
        all_targets.append(Path("/var/log/dpkg.log"))
        existing_logs = sorted(Path("/var/log").glob("*.log"))
        skip_names = {p.name for p in all_targets}
        for candidate in existing_logs:
            if candidate.name in skip_names:
                continue
            try:
                if candidate.stat().st_size > max_size:
                    continue
            except OSError:
                continue
            all_targets.append(candidate)
            skip_names.add(candidate.name)

    for log_path in all_targets:
        _capture(log_path)

    print(f"[+] Collected logs (mode: {mode})")


def package_results(base_output_dir: Path, triage_dir: Path) -> Path:
    "Package collected artifacts into a timestamped ZIP file."
    timestamp = triage_dir.name
    if timestamp.startswith("triage_"):
        timestamp = timestamp[len("triage_") :]
    clean_stamp = timestamp.replace("-", "").replace(":", "")
    archive_name = f"triage_{clean_stamp}.zip"
    archive_path = base_output_dir / archive_name
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for file_path in triage_dir.rglob("*"):
            archive.write(file_path, arcname=file_path.relative_to(triage_dir.parent))
    print(f"[+] Packaged triage directory into {archive_path}")
    return archive_path


def _run_main() -> int:
    try:
        return main()
    except Exception as exc:
        print(f"[!] Unexpected error: {exc}", file=sys.stderr)
        return 1


def main() -> int:
    "Parse arguments and orchestrate triage execution."
    print("Linux Incident Response Triage Tool (for educational use)")
    parser = ArgumentParser(description="Incident response triage helper.")
    parser.add_argument("--mode", choices=("quick", "full"), default="quick")
    parser.add_argument("--output", default=".")
    parser.add_argument("--no-zip", action="store_true", help="Skip creating a ZIP archive")
    parser.add_argument("--config", default=None, help="Path to JSON config file")
    args = parser.parse_args()

    config_path = Path(args.config) if args.config else None
    config = _load_config(config_path)
    collectors = config.get("collectors", {})

    base_output_dir = Path(args.output).expanduser().resolve()
    base_output_dir.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    triage_dir = base_output_dir / f"triage_{timestamp}"
    triage_dir.mkdir(parents=True, exist_ok=True)

    print(f"[+] Created triage directory at {triage_dir}")

    if collectors.get("system_info", True):
        collect_system_info(triage_dir)
    if collectors.get("process_list", True):
        collect_process_list(triage_dir)
    if collectors.get("network_info", True):
        collect_network_info(triage_dir)
    if collectors.get("users_and_logins", True):
        collect_users_and_logins(triage_dir)
    if collectors.get("logs", True):
        collect_logs(triage_dir, args.mode, config)

    if not args.no_zip:
        package_results(base_output_dir, triage_dir)
    else:
        print("[+] Skipped ZIP packaging (per --no-zip)")

    return 0


if __name__ == "__main__":
    raise SystemExit(_run_main())
