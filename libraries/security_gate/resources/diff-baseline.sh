#!/bin/bash
set -euo pipefail

CURRENT_REPORT="${1:?Usage: diff-baseline.sh <current-report.json> <baseline-report.json> <output-diff.json>}"
BASELINE_REPORT="${2:?Missing baseline report}"
DIFF_OUTPUT="${3:?Missing diff output file}"

if [ ! -f "$BASELINE_REPORT" ]; then
    echo "No baseline report found at ${BASELINE_REPORT}. Treating all findings as new."
    cp "$CURRENT_REPORT" "$DIFF_OUTPUT"
    exit 0
fi

python3 -c "
import json, sys, os
from datetime import datetime, timezone

with open('${CURRENT_REPORT}', 'r') as f:
    current = json.load(f)

with open('${BASELINE_REPORT}', 'r') as f:
    baseline = json.load(f)

current_vulns = current.get('vulnerabilities', [])
baseline_vulns = baseline.get('vulnerabilities', [])

baseline_keys = set()
for v in baseline_vulns:
    key = (v.get('id', ''), v.get('package', ''), v.get('version', ''))
    baseline_keys.add(key)

new_vulns = []
resolved_vulns = []
persisting_vulns = []

current_keys = set()
for v in current_vulns:
    key = (v.get('id', ''), v.get('package', ''), v.get('version', ''))
    current_keys.add(key)
    if key not in baseline_keys:
        v['diff_status'] = 'NEW'
        new_vulns.append(v)
    else:
        v['diff_status'] = 'PERSISTING'
        persisting_vulns.append(v)

for v in baseline_vulns:
    key = (v.get('id', ''), v.get('package', ''), v.get('version', ''))
    if key not in current_keys:
        v['diff_status'] = 'RESOLVED'
        resolved_vulns.append(v)

new_counts = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0, 'Negligible': 0}
for v in new_vulns:
    sev = v.get('severity', 'Unknown')
    if sev in new_counts:
        new_counts[sev] += 1

resolved_counts = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0, 'Negligible': 0}
for v in resolved_vulns:
    sev = v.get('severity', 'Unknown')
    if sev in resolved_counts:
        resolved_counts[sev] += 1

diff_report = {
    'generated_at': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
    'current_scan': current.get('generated_at', ''),
    'baseline_scan': baseline.get('generated_at', ''),
    'summary': {
        'new_findings': len(new_vulns),
        'resolved_findings': len(resolved_vulns),
        'persisting_findings': len(persisting_vulns),
        'total_current': len(current_vulns),
        'total_baseline': len(baseline_vulns)
    },
    'new_vulnerability_counts': new_counts,
    'resolved_vulnerability_counts': resolved_counts,
    'new_vulnerabilities': new_vulns,
    'resolved_vulnerabilities': resolved_vulns,
    'persisting_vulnerabilities': persisting_vulns
}

with open('${DIFF_OUTPUT}', 'w') as f:
    json.dump(diff_report, f, indent=2)

print(f'Diff complete: {len(new_vulns)} new, {len(resolved_vulns)} resolved, {len(persisting_vulns)} persisting')
"
