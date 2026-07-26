"""
STEP 1: Enumerate Active Processes
-----------------------------------
Captures PID, PPID, process name, executable file path, command line,
and a SHA-256 hash of the executable (used later as a lightweight
substitute for digital-signature verification).

Cross-platform via psutil; hash/signature capture degrades gracefully
if a process's exe can't be read (permissions, already exited, etc).
"""

import hashlib
import psutil
from datetime import datetime


def _hash_file(path, block_size=65536):
    """Return SHA-256 hex digest of a file, or None if unreadable."""
    if not path:
        return None
    try:
        sha256 = hashlib.sha256()
        with open(path, "rb") as f:
            for block in iter(lambda: f.read(block_size), b""):
                sha256.update(block)
        return sha256.hexdigest()
    except (OSError, PermissionError, FileNotFoundError):
        return None


def enumerate_processes():
    """
    Walk every running process and capture forensic-relevant fields.

    Returns:
        list[dict]: one record per process
    """
    records = []

    for proc in psutil.process_iter(
        ["pid", "ppid", "name", "exe", "cmdline", "username", "create_time"]
    ):
        try:
            info = proc.info
            exe_path = info.get("exe") or ""
            record = {
                "pid": info.get("pid"),
                "ppid": info.get("ppid"),
                "name": (info.get("name") or "").strip(),
                "exe_path": exe_path,
                "cmdline": " ".join(info.get("cmdline") or []),
                "username": info.get("username"),
                "create_time": datetime.fromtimestamp(
                    info.get("create_time")
                ).isoformat() if info.get("create_time") else None,
                "sha256": _hash_file(exe_path),
            }
            records.append(record)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            # Process exited mid-scan or we lack permission - skip, don't crash
            continue

    return records


if __name__ == "__main__":
    procs = enumerate_processes()
    print(f"Captured {len(procs)} processes")
    for p in procs[:5]:
        print(p)
