"""Check CLI contracts using only local synthetic examples."""
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / '_build/native/debug/build/cmd/csaf_check/csaf_check.exe'


def run(*args, code=0):
    proc = subprocess.run([BIN, *args], cwd=ROOT, timeout=5, capture_output=True, text=True)
    if proc.returncode != code:
        raise RuntimeError((args, proc.returncode, proc.stderr, proc.stdout))
    return proc.stdout


csaf, openvex = 'examples/csaf.json', 'examples/openvex.json'
assert json.loads(run('validate', openvex))['valid']
assert run('validate', csaf, '--profile', 'csaf_vex', '--format', 'md').startswith('# Valid')
assert not json.loads(run('validate', csaf, '--profile', 'alien', code=1))['valid']
assert json.loads(run('cpe-match', 'cpe:/a:example', 'cpe:/a:example:widget'))['relation'] == 'Superset'
assert not json.loads(run('cpe-match', 'invalid', 'cpe:/', code=2))['valid']
command = ['triage', '--assets', 'examples/assets.json', '--advisories']
output = run(*command, csaf, openvex)
assert output == run(*command, openvex, csaf)
row, = json.loads(output)['decisions']
assert row['status'] == 'conflict' and len(row['evidence']) == 2
with tempfile.TemporaryDirectory() as folder:
    path = Path(folder) / 'input.json'
    for payload, rule, code in [(b'{', 'json', 1), (b'\xff', 'io', 2),
                                (b'[' * 5000, 'limit.depth', 1),
                                (b' ' * 4194305, 'limit.bytes', 2)]:
        path.write_bytes(payload)
        error = json.loads(run('validate', path, code=code))['diagnostics'][0]
        assert error['rule'] == rule and error['severity'] == 'error', error
print('CLI smoke checks passed')
