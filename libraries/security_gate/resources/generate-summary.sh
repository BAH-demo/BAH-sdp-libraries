#!/bin/bash
set -euo pipefail

CONSOLIDATED_REPORT="${1:?Usage: generate-summary.sh <consolidated-report.json> <output-summary.txt>}"
SUMMARY_FILE="${2:?Missing output summary file}"

python3 -c "
import json, sys, os
from datetime import datetime, timezone

with open('${CONSOLIDATED_REPORT}', 'r') as f:
    data = json.load(f)

title = data.get('title', 'Security Scan Report')
project = data.get('project', 'Unknown')
generated = data.get('generated_at', '')
build = data.get('pipeline_build', 'N/A')
agg = data.get('aggregate_summary', {})
counts = agg.get('severity_counts', {})
total = agg.get('total_unique_findings', 0)
scanners = agg.get('scanners_used', [])
scanner_results = data.get('scanner_results', [])
vulns = data.get('vulnerabilities', [])
approval = data.get('approval', {})

lines = []
lines.append('=' * 72)
lines.append(f'  {title}')
lines.append('=' * 72)
lines.append(f'  Project:      {project}')
lines.append(f'  Generated:    {generated}')
lines.append(f'  Build:        {build}')
lines.append(f'  Scanners:     {\", \".join(scanners)}')
lines.append('')
lines.append('-' * 72)
lines.append('  AGGREGATE VULNERABILITY SUMMARY')
lines.append('-' * 72)
lines.append(f'  Total Unique Findings: {total}')
lines.append(f'  Critical:  {counts.get(\"Critical\", 0)}')
lines.append(f'  High:      {counts.get(\"High\", 0)}')
lines.append(f'  Medium:    {counts.get(\"Medium\", 0)}')
lines.append(f'  Low:       {counts.get(\"Low\", 0)}')
lines.append('')

lines.append('-' * 72)
lines.append('  PER-SCANNER BREAKDOWN')
lines.append('-' * 72)
for sr in scanner_results:
    sc = sr.get('severity_counts', {})
    lines.append(f'  Scanner: {sr.get(\"scanner\", \"unknown\")}  |  Target: {sr.get(\"target\", \"unknown\")}')
    lines.append(f'    Findings: {sr.get(\"total_findings\", 0)}  |  C:{sc.get(\"Critical\",0)} H:{sc.get(\"High\",0)} M:{sc.get(\"Medium\",0)} L:{sc.get(\"Low\",0)}')
    if sr.get('misconfigurations'):
        lines.append(f'    IaC Misconfigurations: {len(sr[\"misconfigurations\"])}')
    lines.append('')

if vulns:
    crit_vulns = [v for v in vulns if v.get('severity') == 'Critical']
    high_vulns = [v for v in vulns if v.get('severity') == 'High']

    if crit_vulns:
        lines.append('-' * 72)
        lines.append('  CRITICAL VULNERABILITIES (Requires Immediate Action)')
        lines.append('-' * 72)
        for v in crit_vulns[:20]:
            fix = ', '.join(v.get('fix_versions', [])) or 'No fix available'
            lines.append(f'  [{v.get(\"id\",\"\")}] {v.get(\"package\",\"\")} {v.get(\"version\",\"\")}')
            lines.append(f'    Fix: {fix}')
            lines.append(f'    Source: {v.get(\"data_source\",\"\")}')
            scanners_found = [v.get('source_scanner', '')]
            if v.get('additional_scanners'):
                scanners_found.extend(v['additional_scanners'])
            lines.append(f'    Detected by: {\", \".join(set(scanners_found))}')
            lines.append('')

    if high_vulns:
        lines.append('-' * 72)
        lines.append('  HIGH VULNERABILITIES')
        lines.append('-' * 72)
        for v in high_vulns[:30]:
            fix = ', '.join(v.get('fix_versions', [])) or 'No fix available'
            lines.append(f'  [{v.get(\"id\",\"\")}] {v.get(\"package\",\"\")} {v.get(\"version\",\"\")}')
            lines.append(f'    Fix: {fix}')
            lines.append('')

lines.append('-' * 72)
lines.append('  APPROVAL STATUS')
lines.append('-' * 72)
lines.append(f'  Status:   {approval.get(\"status\", \"PENDING_REVIEW\")}')
lines.append(f'  Reviewer: {approval.get(\"reviewer\", \"Not assigned\")}')
lines.append('')

go_no_go = 'GO' if counts.get('Critical', 0) == 0 and counts.get('High', 0) == 0 else 'NO-GO'
lines.append('=' * 72)
lines.append(f'  RECOMMENDATION: {go_no_go}')
if go_no_go == 'NO-GO':
    lines.append('  Action Required: Remediate Critical/High findings before deployment')
else:
    lines.append('  All critical and high severity findings have been addressed')
lines.append('=' * 72)

summary = '\n'.join(lines)
print(summary)

with open('${SUMMARY_FILE}', 'w') as f:
    f.write(summary)
"
