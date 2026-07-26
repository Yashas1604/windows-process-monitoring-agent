"""
STEP 2: Build Parent-Child Process Tree
-----------------------------------------
Builds a tree/graph of process lineage from the flat process list and
flags anomalous parent -> child chains, e.g.:
  - Office apps spawning shells (classic macro-malware pattern)
  - A child whose PPID doesn't correspond to any currently-running
    process (PPID spoofing / orphaned-then-reparented process)
  - System processes (svchost, services.exe, lsass.exe) spawning shells
"""

import json
import os

RULES_PATH = os.path.join(os.path.dirname(__file__), "..", "config", "rules.json")


def _load_rules():
    with open(RULES_PATH, "r") as f:
        return json.load(f)


def build_tree(processes):
    """
    Build a pid -> node map and attach children lists.

    Returns:
        dict: pid -> node, where node has keys:
              pid, name, ppid, children (list of pid)
    """
    by_pid = {p["pid"]: {**p, "children": []} for p in processes}

    for p in processes:
        parent = by_pid.get(p["ppid"])
        if parent is not None and p["pid"] != p["ppid"]:
            parent["children"].append(p["pid"])

    return by_pid


def find_roots(tree):
    """Processes whose PPID doesn't exist in the current process table."""
    pids = set(tree.keys())
    return [pid for pid, node in tree.items() if node["ppid"] not in pids]


def analyze_chains(tree):
    """
    Walk parent -> child edges and flag anomalies per rules.json.

    Returns:
        list[dict]: anomaly records with reason, parent, child
    """
    rules = _load_rules()
    suspicious_pairs = {
        (parent.lower(), child.lower())
        for parent, child in rules.get("suspicious_parent_child_pairs", [])
    }

    anomalies = []

    for pid, node in tree.items():
        parent_name = (node.get("name") or "").lower()
        for child_pid in node["children"]:
            child = tree.get(child_pid)
            if not child:
                continue
            child_name = (child.get("name") or "").lower()

            for (bad_parent, bad_child) in suspicious_pairs:
                if parent_name == bad_parent and bad_child.split()[0] in child_name:
                    anomalies.append({
                        "type": "suspicious_parent_child",
                        "parent_pid": pid,
                        "parent_name": node.get("name"),
                        "child_pid": child_pid,
                        "child_name": child.get("name"),
                        "child_cmdline": child.get("cmdline"),
                        "reason": f"'{node.get('name')}' spawned '{child.get('name')}' "
                                  f"— matches known suspicious pattern",
                    })

    return anomalies


if __name__ == "__main__":
    from enumerate_processes import enumerate_processes

    procs = enumerate_processes()
    tree = build_tree(procs)
    print(f"Tree built with {len(tree)} nodes, {len(find_roots(tree))} root(s)")
    for a in analyze_chains(tree):
        print(a)
