#!/bin/bash
set -euo pipefail

REPORT_FILES="${1:?Usage: generate-body-of-evidence.sh <report-files> <output.json> <project-name> <title>}"
OUTPUT_FILE="${2:?Missing output file}"
PROJECT_NAME="${3:-Unknown Project}"
REPORT_TITLE="${4:-Security Scan Body of Evidence}"

python3 -c "
import json, sys, os
from datetime import datetime, timezone

report_files = '${REPORT_FILES}'.strip().split()
project_name = '${PROJECT_NAME}'
report_title = '${REPORT_TITLE}'

all_vulns = []
scanner_summaries = []
aggregate_counts = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0, 'Negligible': 0}

for rf in report_files:
    rf = rf.strip()
    if not rf or not os.path.isfile(rf):
        continue
    try:
        with open(rf, 'r') as f:
            data = json.load(f)
    except (json.JSONDecodeError, FileNotFoundError):
        continue

    scanner = data.get('scanner', 'unknown')
    image = data.get('image', 'unknown')
    vulns = data.get('vulnerabilities', [])
    summary = data.get('summary', {})
    counts = summary.get('severity_counts', {})

    for sev, count in counts.items():
        if sev in aggregate_counts:
            aggregate_counts[sev] += count

    for v in vulns:
        v['source_scanner'] = scanner
        v['source_target'] = image
        v['source_report'] = rf

    all_vulns.extend(vulns)

    scanner_summaries.append({
        'scanner': scanner,
        'target': image,
        'report_file': rf,
        'scan_timestamp': data.get('scan_timestamp', ''),
        'total_findings': summary.get('total', 0),
        'severity_counts': counts,
        'misconfigurations': data.get('misconfigurations', [])
    })

severity_order = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3, 'Negligible': 4, 'Unknown': 5}
all_vulns.sort(key=lambda v: (severity_order.get(v.get('severity', 'Unknown'), 5), v.get('package', '')))

seen = set()
unique_vulns = []
for v in all_vulns:
    key = (v.get('id', ''), v.get('package', ''), v.get('version', ''))
    if key not in seen:
        seen.add(key)
        unique_vulns.append(v)
    else:
        for uv in unique_vulns:
            if (uv.get('id'), uv.get('package'), uv.get('version')) == key:
                if 'additional_scanners' not in uv:
                    uv['additional_scanners'] = []
                uv['additional_scanners'].append(v.get('source_scanner', ''))
                break

boe = {
    'title': report_title,
    'project': project_name,
    'generated_at': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
    'pipeline_build': os.environ.get('BUILD_NUMBER', 'N/A'),
    'pipeline_url': os.environ.get('BUILD_URL', 'N/A'),
    'scanner_results': scanner_summaries,
    'aggregate_summary': {
        'total_unique_findings': len(unique_vulns),
        'total_raw_findings': len(all_vulns),
        'severity_counts': aggregate_counts,
        'scanners_used': list(set(s['scanner'] for s in scanner_summaries))
    },
    'vulnerabilities': unique_vulns,
    'approval': {
        'status': 'PENDING_REVIEW',
        'reviewer': '',
        'reviewed_at': '',
        'notes': ''
    }
}

with open('${OUTPUT_FILE}', 'w') as f:
    json.dump(boe, f, indent=2)

print(f'Body of Evidence generated: {len(unique_vulns)} unique findings from {len(scanner_summaries)} scan(s)')
"
