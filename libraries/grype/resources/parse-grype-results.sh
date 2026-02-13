#!/bin/bash
set -euo pipefail

RAW_RESULTS="${1:?Usage: parse-grype-results.sh <raw-results.json> <output.json> <image-name> <scanner>}"
OUTPUT_FILE="${2:?Missing output file}"
IMAGE_NAME="${3:?Missing image name}"
SCANNER="${4:-grype}"

if [ ! -f "$RAW_RESULTS" ]; then
    echo "{\"scanner\":\"${SCANNER}\",\"image\":\"${IMAGE_NAME}\",\"scan_timestamp\":\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\",\"vulnerabilities\":[],\"summary\":{\"total\":0,\"severity_counts\":{\"Critical\":0,\"High\":0,\"Medium\":0,\"Low\":0,\"Negligible\":0}}}" > "$OUTPUT_FILE"
    exit 0
fi

cat "$RAW_RESULTS" | python3 -c "
import json, sys
from datetime import datetime, timezone

raw = json.load(sys.stdin)
matches = raw.get('matches', [])
image_name = '${IMAGE_NAME}'
scanner = '${SCANNER}'

vulns = []
severity_counts = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0, 'Negligible': 0}

for m in matches:
    vuln = m.get('vulnerability', {})
    artifact = m.get('artifact', {})
    sev = vuln.get('severity', 'Unknown')
    if sev in severity_counts:
        severity_counts[sev] += 1

    locations = [loc.get('path', '') for loc in artifact.get('locations', [])]

    fix_versions = []
    if vuln.get('fix', {}).get('versions'):
        fix_versions = vuln['fix']['versions']

    vulns.append({
        'id': vuln.get('id', ''),
        'severity': sev,
        'package': artifact.get('name', ''),
        'version': artifact.get('version', ''),
        'type': artifact.get('type', ''),
        'locations': locations,
        'data_source': vuln.get('dataSource', ''),
        'description': vuln.get('description', ''),
        'fix_versions': fix_versions,
        'related_vulnerabilities': [rv.get('id', '') for rv in m.get('relatedVulnerabilities', [])]
    })

severity_order = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3, 'Negligible': 4, 'Unknown': 5}
vulns.sort(key=lambda v: (severity_order.get(v['severity'], 5), v['package']))

report = {
    'scanner': scanner,
    'image': image_name,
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
