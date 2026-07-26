"""
Windows Service & Process Monitoring Agent
=============================================
Practical implementation of the 6-step workflow:

    START
      -> STEP 1: Enumerate Active Processes
      -> STEP 2: Build Parent-Child Process Tree
      -> STEP 3: Audit Startup Services
      -> STEP 4: Unauthorized Process Detection
      -> STEP 5: Generate Alerts
      -> STEP 6: Reporting (Export Final Detection Report)
    END

Usage:
    python main.py                 # run a scan, write reports/ folder
    python main.py --json-only     # only export JSON (faster, scriptable)

Note: process enumeration (Steps 1-2, 4) runs on any OS via psutil.
Service auditing (Step 3) requires Windows (uses psutil.win_service_iter()).
On non-Windows systems it will log a notice and continue with an empty
service list, so the rest of the pipeline (and the report) still runs.
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "monitor"))

from enumerate_processes import enumerate_processes
from process_tree import build_tree, analyze_chains
from service_audit import audit_services
from detection import detect_unauthorized
from alerts import generate_alerts
from reporting import export_json, export_csv, export_html

REPORT_DIR = os.path.join(os.path.dirname(__file__), "reports")


def run_scan(json_only=False):
    print("=" * 60)
    print("Windows Service & Process Monitoring Agent")
    print("=" * 60)

    print("\n[STEP 1] Enumerating active processes...")
    processes = enumerate_processes()
    print(f"  -> {len(processes)} processes captured")

    print("[STEP 2] Building parent-child process tree...")
    tree = build_tree(processes)
    tree_anomalies = analyze_chains(tree)
    print(f"  -> {len(tree_anomalies)} suspicious parent-child chain(s) found")

    print("[STEP 3] Auditing startup services...")
    services = audit_services()
    flagged_services = [s for s in services if s.get("flagged")]
    print(f"  -> {len(services)} services scanned, {len(flagged_services)} flagged")

    print("[STEP 4] Checking processes against whitelist/blacklist...")
    findings = detect_unauthorized(processes)
    print(f"  -> {len(findings)} unauthorized/unlisted process finding(s)")

    print("[STEP 5] Generating alerts...")
    alerts = generate_alerts(tree_anomalies, services, findings)
    print(f"  -> {len(alerts)} total alerts generated")

    print("[STEP 6] Exporting detection report...")
    json_path = export_json(alerts, REPORT_DIR)
    print(f"  -> JSON:  {json_path}")

    if not json_only:
        csv_path = export_csv(alerts, REPORT_DIR)
        print(f"  -> CSV:   {csv_path}")
        html_path = export_html(
            alerts, REPORT_DIR,
            scan_meta={"process_count": len(processes), "service_count": len(services)},
        )
        print(f"  -> HTML:  {html_path}")

    print("\nEND — scan complete.")
    return alerts


def parse_args():
    parser = argparse.ArgumentParser(description="Windows Service & Process Monitoring Agent")
    parser.add_argument("--json-only", action="store_true",
                         help="Only export JSON report (skip CSV/HTML)")
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    run_scan(json_only=args.json_only)
