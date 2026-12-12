"""Run native benchmarks, passing an explicitly selected local advisory."""
import json
import os
from pathlib import Path
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
path = Path(sys.argv[1]) if len(sys.argv) > 1 else (
    root.parent / 'csaf-spec/csaf_2.0/examples/csaf/cisco-sa-20180328-smi2.json')
payload = json.dumps(json.loads(path.read_bytes()), separators=(',', ':'))
print(path.name, len(payload), 'compact bytes,', payload.count('"product_id":'), 'product IDs', flush=True)
subprocess.run(['moon', 'bench', '--target', 'native', '--release'], cwd=root,
               env={**os.environ, 'MOONCSAF_BENCH_JSON': payload}, check=True)
