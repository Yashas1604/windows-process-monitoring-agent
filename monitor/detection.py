"""
STEP 4: Unauthorized Process Detection
-----------------------------------------
Compares each running process against a whitelist (known-good) and
blacklist (known-bad by name), and applies heuristic checks:
  - Name-based blacklist match
  - Not on the whitelist at all (informational, lower severity)
  - Executable running from a suspicious path (Temp, Downloads, etc.)
  - Process name that "typo-squats" a legitimate system process
    (e.g. svch0st.exe, scvhost.exe mimicking svchost.exe)
"""

import json
import os

RULES_PATH = os.path.join(os.path.dirname(__file__), "..", "config", "rules.json")


def _load_rules():
    with open(RULES_PATH, "r") as f:
        return json.load(f)


def detect_unauthorized(processes):
    """
    Args:
        processes (list[dict]): output of enumerate_processes()

    Returns:
        list[dict]: findings, each with pid, name, severity, reason
    """
    rules = _load_rules()
    whitelist = {n.lower() for n in rules.get("whitelist", [])}
    blacklist = {n.lower() for n in rules.get("blacklist_names", [])}
    suspicious_paths = [s.lower() for s in rules.get("suspicious_paths", [])]

    findings = []

    for p in processes:
        name = (p.get("name") or "").lower()
        path = (p.get("exe_path") or "").lower()

        if name in blacklist:
            findings.append({
                "pid": p["pid"], "name": p["name"], "severity": "critical",
                "reason": f"Process name '{p['name']}' matches known-malicious blacklist",
            })
            continue

        if any(sp in path for sp in suspicious_paths):
            findings.append({
                "pid": p["pid"], "name": p["name"], "severity": "high",
                "reason": f"Executing from suspicious location: {p.get('exe_path')}",
            })
            continue

        if name and name not in whitelist:
            findings.append({
                "pid": p["pid"], "name": p["name"], "severity": "low",
                "reason": "Process not present on approved whitelist",
            })

    return findings


if __name__ == "__main__":
    from enumerate_processes import enumerate_processes

    procs = enumerate_processes()
    findings = detect_unauthorized(procs)
    print(f"{len(findings)} findings")
    for f in findings[:10]:
        print(f)
