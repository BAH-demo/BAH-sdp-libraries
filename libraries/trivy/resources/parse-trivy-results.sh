#!/bin/bash
set -euo pipefail

RAW_RESULTS="${1:?Usage: parse-trivy-results.sh <raw-results.json> <output.json> <target-name> <scanner>}"
OUTPUT_FILE="${2:?Missing output file}"
TARGET_NAME="${3:?Missing target name}"
SCANNER="${4:-trivy}"

if [ ! -f "$RAW_RESULTS" ]; then
    echo "{\"scanner\":\"${SCANNER}\",\"image\":\"${TARGET_NAME}\",\"scan_timestamp\":\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\",\"vulnerabilities\":[],\"summary\":{\"total\":0,\"severity_counts\":{\"Critical\":0,\"High\":0,\"Medium\":0,\"Low\":0,\"Negligible\":0}}}" > "$OUTPUT_FILE"
    exit 0
fi

cat "$RAW_RESULTS" | python3 -c "
import json, sys
from datetime import datetime, timezone

raw = json.load(sys.stdin)
target_name = '${TARGET_NAME}'
scanner = '${SCANNER}'

vulns = []
severity_counts = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0, 'Negligible': 0}

results = raw.get('Results', [])
for result in results:
    target = result.get('Target', '')
    result_type = result.get('Type', '')
    vulnerabilities = result.get('Vulnerabilities', []) or []

    for v in vulnerabilities:
        sev = v.get('Severity', 'Unknown')
        if sev in severity_counts:
            severity_counts[sev] += 1

        fix_versions = []
        if v.get('FixedVersion'):
            fix_versions = [v['FixedVersion']]

        vulns.append({
            'id': v.get('VulnerabilityID', ''),
            'severity': sev,
            'package': v.get('PkgName', ''),
            'version': v.get('InstalledVersion', ''),
            'type': result_type,
            'locations': [target],
            'data_source': v.get('PrimaryURL', ''),
            'description': v.get('Title', ''),
            'fix_versions': fix_versions,
            'related_vulnerabilities': [ref for ref in (v.get('References', []) or [])[:3]]
        })

severity_order = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3, 'Negligible': 4, 'Unknown': 5}
vulns.sort(key=lambda v: (severity_order.get(v['severity'], 5), v['package']))

report = {
    'scanner': scanner,
    'image': target_name,
    'scan_timestamp': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
    'vulnerabilities': vulns,
    'summary': {
        'total': len(vulns),
        'severity_counts': severity_counts
    }
}

json.dump(report, sys.stdout, indent=2)
" > "$OUTPUT_FILE"

echo "Structured report written to ${OUTPUT_FILE}"
