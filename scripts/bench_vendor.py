"""Run native benchmarks, passing an explicitly selected local advisory."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
source = parser.add_mutually_exclusive_group()
source.add_argument('advisory', type=Path, nargs='?')
source.add_argument('--spec-dir', type=Path, default=root.parent / 'csaf-spec')
args = parser.parse_args()
path = args.advisory or args.spec_dir / 'csaf_2.0/examples/csaf/cisco-sa-20180328-smi2.json'
raw = path.read_bytes()
if args.advisory is None and hashlib.sha256(raw).hexdigest() != (
        '24d0272153cb4aa7602ada3bc9e32b0cf49a8186d4292adee1fa6897dd902d73'):
    parser.error('Cisco example differs from the recorded benchmark input')
payload = json.dumps(json.loads(raw), separators=(',', ':'))
print(path.name, len(payload), 'compact bytes,', payload.count('"product_id":'), 'product IDs', flush=True)
subprocess.run(['moon', 'bench', '--target', 'native', '--release'], cwd=root,
               env={**os.environ, 'MOONCSAF_BENCH_JSON': payload}, check=True)
