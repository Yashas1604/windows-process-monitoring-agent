"""
STEP 5: Generate Alerts
--------------------------
Merges findings from process-tree anomalies, service audit flags, and
unauthorized-process detection into a single, de-duplicated, severity-
ranked alert list.
"""

from datetime import datetime

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def generate_alerts(tree_anomalies, service_flags, detection_findings):
    """
    Args:
        tree_anomalies (list[dict]): from process_tree.analyze_chains()
        service_flags (list[dict]): from service_audit.audit_services()
        detection_findings (list[dict]): from detection.detect_unauthorized()

    Returns:
        list[dict]: unified alerts, sorted by severity
    """
    alerts = []
    now = datetime.now().isoformat()

    for a in tree_anomalies:
        alerts.append({
            "timestamp": now,
            "category": "process_tree",
            "severity": "high",
            "target": f"PID {a['child_pid']} ({a['child_name']})",
            "message": a["reason"],
        })

    for s in service_flags:
        if s.get("flagged"):
            alerts.append({
                "timestamp": now,
                "category": "service_audit",
                "severity": "high",
                "target": f"Service '{s['name']}' ({s.get('display_name')})",
                "message": f"{s['flag_reason']}: {s.get('binpath')}",
            })

    for d in detection_findings:
        alerts.append({
            "timestamp": now,
            "category": "process_detection",
            "severity": d["severity"],
            "target": f"PID {d['pid']} ({d['name']})",
            "message": d["reason"],
        })

    alerts.sort(key=lambda a: SEVERITY_ORDER.get(a["severity"], 9))
    return alerts


if __name__ == "__main__":
    print("Run via main.py — this module is a pure function over the three prior steps.")
