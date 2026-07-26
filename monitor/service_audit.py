"""
STEP 3: Audit Startup Services
--------------------------------
Extracts Windows service configuration: name, display name, start type,
binary path, and running status. Flags services whose binary lives
outside trusted system directories (a common persistence technique -
malware registering itself as a service pointing at a Temp/AppData exe).

Uses psutil.win_service_iter(), which only exists on Windows. On other
platforms this module returns an empty list with a warning so the rest
of the pipeline still runs (useful for development/testing off-Windows).
"""

import json
import os
import sys
import psutil

RULES_PATH = os.path.join(os.path.dirname(__file__), "..", "config", "rules.json")


def _load_rules():
    with open(RULES_PATH, "r") as f:
        return json.load(f)


def audit_services():
    """
    Enumerate Windows services and flag ones with untrusted binary paths.

    Returns:
        list[dict]: one record per service, each with a "flagged" bool
                     and "flag_reason" if applicable.
    """
    if sys.platform != "win32" or not hasattr(psutil, "win_service_iter"):
        print("[service_audit] Not running on Windows - skipping live service "
              "enumeration (psutil.win_service_iter unavailable).")
        return []

    rules = _load_rules()
    allowlist_dirs = [d.lower() for d in
                       rules.get("auto_start_service_paths_allowlist_dirs", [])]

    services = []
    for svc in psutil.win_service_iter():
        try:
            d = svc.as_dict()
        except Exception:
            continue

        bin_path = (d.get("binpath") or "").lower()
        flagged = False
        reason = None

        if d.get("start_type") in ("automatic", "manual") and bin_path:
            in_allowlist = any(bin_path.startswith(a) for a in allowlist_dirs)
            if not in_allowlist:
                flagged = True
                reason = "Binary path outside trusted system directories"

        services.append({
            "name": d.get("name"),
            "display_name": d.get("display_name"),
            "start_type": d.get("start_type"),
            "status": d.get("status"),
            "username": d.get("username"),
            "binpath": d.get("binpath"),
            "pid": d.get("pid"),
            "flagged": flagged,
            "flag_reason": reason,
        })

    return services


if __name__ == "__main__":
    svcs = audit_services()
    print(f"Audited {len(svcs)} services")
    for s in [s for s in svcs if s["flagged"]][:10]:
        print(s)
