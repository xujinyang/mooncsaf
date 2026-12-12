"""Run each indexed document in a separate native process; compare both oracles."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

from oasis_suite import DEFAULT_REPORT, DEFAULT_SPEC, ROOT, TOTALS, suite


def evaluate(binary, path, rule, expected, valid):
    proc = subprocess.run([binary, 'harness-eval', path], capture_output=True,
                          text=True, timeout=10, check=True)
    report = json.loads(proc.stdout)
    findings = report['diagnostics']
    if not isinstance(findings, list) or any(
            item['severity'] not in ('error', 'warning', 'info') or
            not isinstance(item['pointer'], str) or not isinstance(item['rule'], str)
            for item in findings):
        raise ValueError(f'Malformed diagnostics for {path}')
    targets = [item['pointer'] for item in findings if item['rule'] == rule]
    errors = [item for item in findings if item['severity'] == 'error']
    if report['valid'] is not (not errors):
        raise ValueError(f'Inconsistent report for {path}')
    return dict(rule=rule, file=path.name, expected=expected, observed=bool(targets),
                expected_valid=valid, observed_valid=report['valid'],
                errors=[item['rule'] for item in errors], target_pointers=targets,
                error_pointers=[item['pointer'] for item in errors],
                rule_ok=bool(targets) is expected, valid_ok=report['valid'] is valid)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--spec-dir', type=Path, default=DEFAULT_SPEC, help='oasis-tcs/csaf checkout root')
    parser.add_argument('--binary', type=Path, default=ROOT / '_build/bin/csaf-check')
    parser.add_argument('--out', type=Path, default=DEFAULT_REPORT)
    args = parser.parse_args()
    if args.out.resolve().is_relative_to(args.spec_dir.resolve()):
        parser.error('Write the report outside the upstream checkout')
    args.out.unlink(missing_ok=True)
    cases = suite(args.spec_dir)
    binary = args.binary.resolve()
    if not binary.is_file():
        parser.error(f'Missing {binary}; run bash scripts/build-cli.sh first')
    rows = {group: [] for group in TOTALS}
    for path, (group, rule, expected, valid) in cases.items():
        row = evaluate(binary, path, rule, expected, valid)
        rows[group].append(row)
        if not (row['rule_ok'] and row['valid_ok']):
            print('MISMATCH', json.dumps(row))
    failures = 0
    for group, records in rows.items():
        matched = sum(row['rule_ok'] for row in records)
        validity = sum(row['valid_ok'] for row in records)
        both = sum(row['rule_ok'] and row['valid_ok'] for row in records)
        failures += len(records) - both
        print(f'{group}: rule {matched}/{len(records)}, validity {validity}/{len(records)}, both {both}/{len(records)}')
    print(f'74 rules; {len(cases)} documents; {failures} discrepancies')
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(rows, indent=2) + '\n', encoding='utf-8')
    return 1 if failures else 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        print(f'Harness error: {error}', file=sys.stderr)
        sys.exit(2)
