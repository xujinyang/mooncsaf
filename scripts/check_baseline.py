"""Verify a completed strict run, never invoke or override the validator."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from oasis_suite import DEFAULT_REPORT, DEFAULT_SPEC, TOTALS, suite

DUPLICATE = '/product_tree/full_product_names/0/product_identification_helper/hashes/0/file_hashes/1/algorithm'
KNOWN = {
    'optional/oasis_csaf_tc-csaf_2_0-2021-6-2-08-02.json':
        ('6.2.8', True, True, True, False, ['6.1.25'], [DUPLICATE], [DUPLICATE]),
    'optional/oasis_csaf_tc-csaf_2_0-2021-6-2-09-02.json':
        ('6.2.9', True, True, True, False, ['6.1.25'], [DUPLICATE], [DUPLICATE]),
    'informative/oasis_csaf_tc-csaf_2_0-2021-6-3-06-02.json':
        ('6.3.6', True, False, True, True, [], [], []),
}
BLOCKING_SHA256 = '3c86749d2a3d7deb76199743d6c63621e5d12ff7fd6ec514af999b4e8157c30a'


def verify(rows, cases):
    if not isinstance(rows, dict) or set(rows) != set(TOTALS):
        raise ValueError('Missing or unexpected report group')
    pending = {(group, path.name): (rule, expected, valid)
               for path, (group, rule, expected, valid) in cases.items()}
    differences = {}
    blocking = {}
    for group, records in rows.items():
        if not isinstance(records, list) or len(records) != TOTALS[group]:
            raise ValueError(f'Incomplete {group} results')
        for row in records:
            name = row['file']
            rule, expected, valid = pending.pop((group, name))
            targets, pointers, errors = row['target_pointers'], row['error_pointers'], row['errors']
            if any(not isinstance(items, list) or not all(isinstance(item, str) for item in items)
                   for items in (targets, pointers, errors)) or len(pointers) != len(errors):
                raise ValueError(f'Malformed evidence: {name}')
            actual, actual_valid = bool(targets), not errors
            if (row['rule'] != rule or row['expected'] is not expected or
                    row['expected_valid'] is not valid or row['observed'] is not actual or
                    row['observed_valid'] is not actual_valid or
                    row['rule_ok'] is not (actual is expected) or
                    row['valid_ok'] is not (actual_valid is valid)):
                raise ValueError(f'Inconsistent oracle or result: {name}')
            if errors:
                blocking[name] = errors
            if actual != expected or actual_valid != valid:
                differences[f'{group}/{name}'] = (rule, expected, actual, valid, actual_valid,
                                                 errors, targets, pointers)
    if pending or differences != KNOWN:
        raise ValueError(f'Expected exactly the three documented discrepancies; got {differences}')
    if hashlib.sha256(json.dumps(blocking, sort_keys=True).encode()).hexdigest() != BLOCKING_SHA256:
        raise ValueError('Blocking findings changed, including on already-invalid documents')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--spec-dir', type=Path, default=DEFAULT_SPEC)
    parser.add_argument('--report', type=Path, default=DEFAULT_REPORT)
    parser.add_argument('--strict-exit', type=int, required=True)
    args = parser.parse_args()
    if args.strict_exit != 1:
        parser.error(f'Expected strict discrepancy exit 1, got {args.strict_exit}')
    verify(json.loads(args.report.read_bytes()), suite(args.spec_dir))
    print('Baseline verified: 239 records, exactly 3 known differences; strict exit remains 1.')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        sys.exit(f'Baseline rejected: {error}')
