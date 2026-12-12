"""Read and verify a local checkout of the pinned, external CSAF 2.0 suite."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SPEC = ROOT.parent / 'csaf-spec'
DEFAULT_REPORT = ROOT / '_build/oasis.json'
REVISION = 'e8fdccc765bca69456a91daa6a847288803164c1'
INDEX_SHA256 = '920cea0e039fe9e61cace0d9500b87cf87f873ca03b3ee27c6c01efe6c3b07e0'
DATA = Path('csaf_2.0/test/validator/data')
TOTALS = {'mandatory': 147, 'optional': 51, 'informative': 41}


def suite(spec_dir):
    spec = spec_dir.resolve()
    root = spec / DATA
    if not (spec / '.git').exists():
        raise ValueError(f'Pass --spec-dir pointing to an oasis-tcs/csaf Git checkout, not {spec}')
    head = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=spec, text=True).strip()
    if head != REVISION:
        raise ValueError(f'Expected OASIS commit {REVISION}, got {head}')
    index = (root / 'testcases.json').read_bytes()
    digest = hashlib.sha256(index).hexdigest()
    if digest != INDEX_SHA256:
        raise ValueError(f'Unexpected testcases.json SHA-256: {digest}')
    subprocess.run(['git', 'diff', '--exit-code', '--name-only', 'HEAD', '--', DATA],
                   cwd=spec, check=True)
    tests = json.loads(index)['tests']
    cases = {}
    for test in tests:
        group, rule = test['group'], test['id']
        for kind in ('failures', 'valid'):
            for entry in test.get(kind, []):
                path = root / entry['name']
                if path in cases or path.resolve() != path or path.parent != root / group:
                    raise ValueError(f'Duplicate or misplaced case: {path}')
                cases[path] = (group, rule, kind == 'failures', entry['valid'])
    if (len({test['id'] for test in tests}) != 74 or
            Counter(case[0] for case in cases.values()) != TOTALS or
            set(cases) != set(root.glob('*/*.json'))):
        raise ValueError('Missing or unindexed fixtures, or unexpected suite totals')
    print('OASIS commit', head, 'index sha256', digest, flush=True)
    return cases
