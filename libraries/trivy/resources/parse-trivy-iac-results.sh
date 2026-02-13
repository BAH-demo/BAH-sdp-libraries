#!/bin/bash
set -euo pipefail

RAW_RESULTS="${1:?Usage: parse-trivy-iac-results.sh <raw-results.json> <output.json>}"
OUTPUT_FILE="${2:?Missing output file}"

if [ ! -f "$RAW_RESULTS" ]; then
    echo "{\"scanner\":\"trivy-iac\",\"image\":\"iac-scan\",\"scan_timestamp\":\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\",\"vulnerabilities\":[],\"misconfigurations\":[],\"summary\":{\"total\":0,\"severity_counts\":{\"Critical\":0,\"High\":0,\"Medium\":0,\"Low\":0}}}" > "$OUTPUT_FILE"
    exit 0
fi

cat "$RAW_RESULTS" | python3 -c "
import json, sys
from datetime import datetime, timezone

raw = json.load(sys.stdin)

misconfigs = []
severity_counts = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0}

results = raw.get('Results', [])
for result in results:
    target = result.get('Target', '')
    result_type = result.get('Type', '')
    misconfigurations = result.get('Misconfigurations', []) or []

    for m in misconfigurations:
        sev = m.get('Severity', 'Unknown')
        if sev in severity_counts:
            severity_counts[sev] += 1

        misconfigs.append({
            'id': m.get('ID', ''),
            'avd_id': m.get('AVDID', ''),
            'severity': sev,
            'title': m.get('Title', ''),
            'description': m.get('Description', ''),
            'resolution': m.get('Resolution', ''),
            'target': target,
            'type': result_type,
            'status': m.get('Status', ''),
            'primary_url': m.get('PrimaryURL', ''),
            'references': (m.get('References', []) or [])[:3]
        })

severity_order = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3, 'Unknown': 4}
misconfigs.sort(key=lambda m: (severity_order.get(m['severity'], 4), m['id']))

vulns = [{
    'id': m['id'],
    'severity': m['severity'],
    'package': m['target'],
    'version': '',
    'type': m['type'],
    'locations': [m['target']],
    'data_source': m['primary_url'],
    'description': m['title'],
    'fix_versions': [m['resolution']] if m['resolution'] else [],
    'related_vulnerabilities': m['references']
} for m in misconfigs]

report = {
    'scanner': 'trivy-iac',
    'image': 'iac-scan',
    'scan_timestamp': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
    'vulnerabilities': vulns,
    'misconfigurations': misconfigs,
    'summary': {
        'total': len(misconfigs),
        'severity_counts': severity_counts
    }
}

json.dump(report, sys.stdout, indent=2)
" > "$OUTPUT_FILE"

echo "IaC structured report written to ${OUTPUT_FILE}"
