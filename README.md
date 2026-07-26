# Windows Service & Process Monitoring Agent

A practical detection tool that enumerates running Windows processes and
services, builds a parent-child process tree, flags unauthorized or
anomalous activity against configurable whitelist/blacklist rules, and
exports structured detection reports (JSON, CSV, HTML).

## Workflow

```
START
  -> STEP 1: Enumerate Active Processes        (PID, PPID, name, path, SHA-256)
  -> STEP 2: Build Parent-Child Process Tree    (flag suspicious lineage, e.g. winword.exe -> cmd.exe)
  -> STEP 3: Audit Startup Services             (flag services running from untrusted paths)
  -> STEP 4: Unauthorized Process Detection     (whitelist/blacklist comparison)
  -> STEP 5: Generate Alerts                    (severity-ranked, de-duplicated)
  -> STEP 6: Reporting                          (JSON / CSV / HTML export)
END
```

## Project Structure

```
win-process-monitor/
├── main.py                       # Orchestrator - runs all 6 steps
├── config/
│   └── rules.json                # Whitelist, blacklist, suspicious paths & parent-child pairs
├── monitor/
│   ├── enumerate_processes.py    # STEP 1
│   ├── process_tree.py           # STEP 2
│   ├── service_audit.py          # STEP 3 (Windows-only live data via psutil.win_service_iter)
│   ├── detection.py              # STEP 4
│   ├── alerts.py                 # STEP 5
│   └── reporting.py              # STEP 6
└── reports/                      # Generated JSON/CSV/HTML output (created on run)
```

## Detection Logic

- **Process tree anomalies**: parent-child pairs matching known malicious
  patterns (e.g. Office apps spawning shells, `svchost.exe` spawning `cmd.exe`)
- **Service audit**: auto-start/manual services whose binary path falls
  outside trusted system directories (`System32`, `Program Files`, etc.) —
  a common persistence technique
- **Unauthorized process detection**:
  - `critical` — process name matches a known-malicious blacklist
  - `high` — executable running from a suspicious location (Temp, Downloads, AppData\Roaming)
  - `low` — process not present on the approved whitelist (informational)

All rules live in `config/rules.json` — edit it to tune false positives
for your environment instead of touching code.

## Requirements

```
pip install psutil
```

Process enumeration, tree-building, and detection (Steps 1, 2, 4) run on
any OS via `psutil`. Live **service** auditing (Step 3) requires Windows,
since it uses `psutil.win_service_iter()`. On non-Windows systems the tool
logs a notice and continues with an empty service list so the pipeline and
report generation still complete — useful for development off-Windows.

## Usage

```bash
python main.py                # full scan -> reports/detection_report.{json,csv,html}
python main.py --json-only    # faster, scriptable — JSON only
```

## Sample Output

```
[STEP 1] Enumerating active processes...
  -> 187 processes captured
[STEP 2] Building parent-child process tree...
  -> 1 suspicious parent-child chain(s) found
[STEP 3] Auditing startup services...
  -> 245 services scanned, 3 flagged
[STEP 4] Checking processes against whitelist/blacklist...
  -> 12 unauthorized/unlisted process finding(s)
[STEP 5] Generating alerts...
  -> 16 total alerts generated
[STEP 6] Exporting detection report...
  -> JSON:  reports/detection_report.json
  -> CSV:   reports/detection_report.csv
  -> HTML:  reports/detection_report.html
END — scan complete.
```

## Possible Extensions

- Digital signature verification via `win32api.GetFileVersionInfo` /
  `signtool` instead of hash-only checks
- Scheduled-task auditing (`schtasks /query`) as an additional persistence check
- Continuous monitoring mode (poll on an interval, diff against previous scan)
- Streamlit dashboard for live visualization (consistent with other
  portfolio tools in this series)
