"""Run each indexed document in a separate native process; compare both oracles."""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
TOTALS = {'mandatory': 147, 'optional': 51, 'informative': 41}


def evaluate(binary, path, rule, expected, valid):
    proc = subprocess.run([binary, 'harness-eval', path], capture_output=True,
                          text=True, timeout=10, check=True)
    report = json.loads(proc.stdout)
    findings = report['diagnostics']
    actual = any(item['rule'] == rule for item in findings)
    errors = [item['rule'] for item in findings if item['severity'] == 'error']
    if report['valid'] is not (not errors):
        raise ValueError(f'Inconsistent report for {path}')
    return dict(rule=rule, file=path.name, expected=expected, observed=actual,
                expected_valid=valid, observed_valid=report['valid'], errors=errors,
                rule_ok=actual is expected, valid_ok=report['valid'] is valid)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data', type=Path, default=ROOT.parent / 'csaf-spec/csaf_2.0/test/validator/data')
    parser.add_argument('--binary', type=Path, default=ROOT / '_build/native/debug/build/cmd/csaf_check/csaf_check.exe')
    parser.add_argument('--out', type=Path)
    args = parser.parse_args()
    root = args.data.resolve()
    index = (root / 'testcases.json').read_bytes()
    cases = json.loads(index)['tests']
    seen = set()
    rows = collections.defaultdict(list)
    print('index sha256', hashlib.sha256(index).hexdigest())
    for test in cases:
        group, rule = test['group'], test['id']
        for kind in ['failures', 'valid']:
            for entry in test.get(kind, []):
                path = (root / entry['name']).resolve()
                if path in seen or path.parent != root / group or group not in TOTALS:
                    raise ValueError(f'Duplicate or misplaced case: {path}')
                seen.add(path)
                row = evaluate(args.binary.resolve(), path, rule, kind == 'failures', entry['valid'])
                rows[group].append(row)
                if not (row['rule_ok'] and row['valid_ok']):
                    print('MISMATCH', json.dumps(row))
    if seen != set(root.glob('*/*.json')) or {key: len(value) for key, value in rows.items()} != TOTALS:
        raise ValueError('Incomplete suite or changed corpus; review upstream index')
    failures = 0
    for group, records in rows.items():
        matched = sum(row['rule_ok'] for row in records)
        validity = sum(row['valid_ok'] for row in records)
        both = sum(row['rule_ok'] and row['valid_ok'] for row in records)
        failures += len(records) - both
        print(f'{group}: rule {matched}/{len(records)}, validity {validity}/{len(records)}, both {both}/{len(records)}')
    print(f'{len(cases)} rules; {len(seen)} documents; {failures} discrepancies')
    if args.out:
        args.out.write_text(json.dumps(rows, indent=2) + '\n', encoding='utf-8')
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
