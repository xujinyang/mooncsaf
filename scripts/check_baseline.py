"""CI policy: retain strict results and fail on any new discrepancy shape."""
from collections import Counter
import json
from pathlib import Path
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
output = root / '_build/oasis-ci.json'
output.unlink(missing_ok=True)
proc = subprocess.run([sys.executable, root / 'scripts/run_oasis_harness.py',
                       '--data', sys.argv[1], '--out', output], cwd=root)
if proc.returncode == 0:
    sys.exit(0)
if proc.returncode != 1 or not output.is_file():
    raise SystemExit('Harness execution failed')
rows = json.loads(output.read_text())
observed = Counter((row['rule'], row['rule_ok'], row['valid_ok'], tuple(row['errors']))
                   for group in rows.values() for row in group
                   if not row['rule_ok'] or not row['valid_ok'])
known = Counter({('6.2.8', True, False, ('6.1.25',)): 1,
                 ('6.2.9', True, False, ('6.1.25',)): 1,
                 ('6.3.6', False, True, ()): 1})
if not observed or observed - known:
    raise SystemExit(f'Unexpected differences: {observed}')
print('Strict discrepancies within documented baseline:', observed)
