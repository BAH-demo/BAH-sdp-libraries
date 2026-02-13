#!/bin/bash
set -euo pipefail

RAW_RESULTS="${1:?Usage: apply-ignore-list.sh <raw-results.json> <ignore-list.yaml> <output.json>}"
IGNORE_LIST="${2:?Missing ignore list file}"
OUTPUT_FILE="${3:?Missing output file}"

if [ ! -f "$RAW_RESULTS" ]; then
    echo "No raw results file found at ${RAW_RESULTS}"
    exit 1
fi

if [ ! -f "$IGNORE_LIST" ]; then
    echo "No ignore list found at ${IGNORE_LIST}. Skipping filtering."
    cp "$RAW_RESULTS" "$OUTPUT_FILE"
    exit 0
fi

python3 -c "
import json, sys

try:
    import yaml
except ImportError:
    try:
        import subprocess
        subprocess.check_call([sys.executable, '-m', 'pip', 'install', '--quiet', 'pyyaml'])
        import yaml
    except Exception:
        print('WARNING: PyYAML not available, skipping ignore list filtering')
        sys.exit(0)

from datetime import datetime, timezone

with open('${IGNORE_LIST}', 'r') as f:
    ignore_config = yaml.safe_load(f)

with open('${RAW_RESULTS}', 'r') as f:
    raw = json.load(f)

ignore_entries = ignore_config.get('ignore', [])
now = datetime.now(timezone.utc)
valid_ignores = set()
skipped_entries = []

for entry in ignore_entries:
    cve_id = entry.get('cve_id', entry.get('vulnerability', ''))
    reason = entry.get('reason', '')
    reviewer = entry.get('reviewer', '')
    expiration = entry.get('expiration', '')

    if not cve_id:
        skipped_entries.append({'entry': entry, 'reason': 'Missing CVE ID'})
        continue
    if not reason:
        skipped_entries.append({'entry': entry, 'reason': 'Missing justification reason'})
        continue
    if not reviewer:
        skipped_entries.append({'entry': entry, 'reason': 'Missing reviewer'})
        continue

    if expiration:
        try:
            if isinstance(expiration, str):
                exp_date = datetime.fromisoformat(expiration.replace('Z', '+00:00'))
            else:
                exp_date = datetime.combine(expiration, datetime.min.time()).replace(tzinfo=timezone.utc)
            if exp_date < now:
                skipped_entries.append({'entry': entry, 'reason': f'Expired on {expiration}'})
                continue
        except (ValueError, TypeError) as e:
            skipped_entries.append({'entry': entry, 'reason': f'Invalid expiration date: {e}'})
            continue

    valid_ignores.add(cve_id)

if skipped_entries:
    print(f'WARNING: {len(skipped_entries)} ignore entries were skipped:')
    for s in skipped_entries:
        print(f'  - {s}')

original_count = len(raw.get('matches', []))
raw['matches'] = [m for m in raw.get('matches', []) if m.get('vulnerability', {}).get('id', '') not in valid_ignores]
filtered_count = original_count - len(raw['matches'])

print(f'Ignore list applied: {filtered_count} vulnerabilities suppressed out of {original_count} total')
print(f'Valid ignore entries: {len(valid_ignores)}')

with open('${OUTPUT_FILE}', 'w') as f:
    json.dump(raw, f, indent=2)
"
