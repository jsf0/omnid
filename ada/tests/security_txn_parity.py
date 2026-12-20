#!/usr/bin/env python3
"""Admit only the exact WAL/prepared-validation/hash-refresh changes."""
import json
import re
import sys
from pathlib import Path

oracle = Path(sys.argv[1]).read_text().splitlines()
ada = Path(sys.argv[2]).read_text().splitlines()
validate = 'a.pf_validate /var/omnid/tmp/validate.conf'
pf_load = 'a.pf_load /var/omnid/artifacts/pf-boot.conf'
problems = []

def crash_record(rows):
    start = rows.index('t.crash.dir')
    end = start + 1
    while end < len(rows) and not rows[end].startswith(('t.', 'a.')):
        end += 1
    return rows[:start] + rows[end:], '\n'.join(rows[start:end])

def fixrun_record(rows):
    start = rows.index('t.audit.fixrun')
    action_start = start
    while action_start > 0 and rows[action_start - 1].startswith('a.'):
        action_start -= 1
    end = start + 1
    while end < len(rows) and not rows[end].startswith(('t.', 'a.')):
        end += 1
    actions = rows[action_start:start]
    record = rows[start:end]
    hashes = []
    normalized = []
    for line in record:
        match = re.search(r'"live_hash_after_fix": "([0-9a-f]{64})"', line)
        if match:
            hashes.append(match.group(1))
            line = re.sub(r'[0-9a-f]{64}', '<hash>', line)
        normalized.append(line)
    if len(hashes) != 1:
        problems.append('audit.fixrun must contain exactly one live_hash_after_fix digest')
        hashes.append('')
    return rows[:action_start] + rows[end:], actions, normalized, hashes[0]

def split_events(rows):
    rest, events = [], []
    for row in rows:
        if re.match(r'^t\.ev\.\d+ \{', row):
            payload = re.sub(r':M(?=[,}])', ':"M"', row.split(' ', 1)[1])
            events.append(json.loads(payload))
        else:
            rest.append(row)
    return rest, events

def hash_only_event(event):
    data = event.get('data', {})
    return (event.get('ev') == 'AUDIT_FIX'
            and data.get('running_drift') is True
            and data.get('file_drift') is False)

old_rest, old_crash = crash_record(oracle)
new_rest, new_crash = crash_record(ada)
old_rest, old_actions, old_fixrun, old_hash = fixrun_record(old_rest)
new_rest, new_actions, new_fixrun, new_hash = fixrun_record(new_rest)
new_validations = new_rest.count(validate) - old_rest.count(validate)
new_rest = [r for r in new_rest if r != validate]
old_rest = [r for r in old_rest if r != validate]
old_rest, old_events = split_events(old_rest)
new_rest, new_events = split_events(new_rest)

expected_old = '''t.crash.dir
  {
    "ok": true,
    "recovered": false
  }'''
expected_new = '''t.crash.dir
  {
    "detail": "WAL listing rejected: refused directory entry dir.json",
    "ok": false,
    "stage": "store"
  }'''
if old_crash != expected_old:
    problems.append('legacy WAL-directory oracle changed unexpectedly')
if new_crash != expected_new:
    problems.append('invalid WAL entry did not produce the exact store refusal')
if old_actions != [pf_load] or new_actions != []:
    problems.append('audit.fixrun effects are not exactly one removed redundant PF load')
if old_fixrun != new_fixrun:
    problems.append('audit.fixrun differs beyond its refreshed live hash')
if new_validations != 3:
    problems.append(f'expected three prepared PF checks after refresh, observed {new_validations}')

old_indices = [i for i, event in enumerate(old_events) if hash_only_event(event)]
new_indices = [i for i, event in enumerate(new_events) if hash_only_event(event)]
if len(old_indices) != 1 or len(new_indices) != 1:
    problems.append('expected exactly one hash-only AUDIT_FIX event per transcript')
else:
    old_i, new_i = old_indices[0], new_indices[0]
    old_event = old_events.pop(old_i)
    new_event = new_events.pop(new_i)
    if old_event.get('msg') != 'audit --fix: live state drifted from committed; re-deploying the committed config':
        problems.append('legacy hash-only repair event changed unexpectedly')
    if new_event.get('msg') != 'audit --fix: recorded state hash is stale; refreshing it without adapter effects':
        problems.append('new audit-refresh event text is missing or incorrect')
    if old_i >= len(old_events):
        problems.append('legacy hash-only REPAIR_OK event is missing')
    else:
        following = old_events[old_i]
        if following.get('ev') != 'REPAIR_OK' or following.get('data', {}).get('live_hash_after_fix') != old_hash:
            problems.append('legacy hash-only REPAIR_OK event is missing or mismatched')
        else:
            old_events.pop(old_i)
    if any(e.get('ev') == 'REPAIR_OK' and e.get('data', {}).get('live_hash_after_fix') == new_hash for e in new_events):
        problems.append('hash-only refresh incorrectly emitted REPAIR_OK')

if old_rest != new_rest:
    problems.append('non-divergent transaction transcript lines differ')
if old_events != new_events:
    problems.append('events differ beyond the exact hash-only refresh and renumbering')
if problems:
    print('FAIL transaction boundary divergences:', '; '.join(problems))
    raise SystemExit(1)
print('PASS intentional WAL-listing, three prepared-PF-validation, and hash-only audit-refresh divergences')
