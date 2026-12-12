"""Reproduce the two offline constants from local IANA and MITRE downloads."""
import argparse
import csv
import hashlib
import io
from pathlib import Path
import re
import zipfile


def languages(path):
    bits = [0] * ((26**2 + 26**3) // 4)
    for record in path.read_text(encoding='utf-8').split('%%'):
        match = re.search(r'^Type: language\nSubtag: ([a-z]+)', record, re.M)
        if not match:
            continue
        word = match.group(1)
        if len(word) not in (2, 3):
            raise ValueError(f'Unsupported primary length: {word}')
        code = 0
        for char in word:
            code = code * 26 + ord(char) - ord('a')
        if len(word) == 3:
            code += 676
        bits[code // 4] |= 1 << (code % 4)
    return ''.join(format(value, 'x') for value in bits)


def weaknesses(path):
    with zipfile.ZipFile(path) as archive:
        with archive.open(archive.namelist()[0]) as data:
            rows = csv.DictReader(io.TextIOWrapper(data, encoding='utf-8-sig'))
            for row in rows:
                value = 0
                for char in row['Name']:
                    value = (value * 131 + ord(char)) % (2**63)
                yield row['CWE-ID'], value


def check(language_file, catalog):
    root = Path(__file__).resolve().parents[1]
    for path, digest in (
        (language_file, '8e63b8727190f7cf5749eab38213958292d08d81da84efadf252ad2186aad113'),
        (catalog, 'b3b8fc1bb6e2398ce4f1a7b0f5f74949f6cd568a26190d203e1103c3aafa6ff5'),
    ):
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise SystemExit(f'Snapshot changed: {path}; review before updating')
    bitmap = (root / 'csaf/languages.mbt').read_text(encoding='utf-8')
    if f'let registered = "{languages(language_file)}"' not in bitmap:
        raise SystemExit('Primary language bitmap differs')
    source = (root / 'csaf/cwe.mbt').read_text(encoding='utf-8')
    labels = [(key, int(value)) for key, value in re.findall(r'"(\d+)": (\d+)L', source)]
    if len(labels) != 956 or labels != list(weaknesses(catalog)):
        raise SystemExit('CWE labels differ')
    print('Snapshot hashes, language bitmap and 956 CWE fingerprints verified')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    parser.add_argument('language_file', type=Path)
    parser.add_argument('catalog', type=Path)
    args = parser.parse_args()
    if args.check:
        check(args.language_file, args.catalog)
    else:
        print('let registered = "' + languages(args.language_file) + '"')
        print('let cwe_labels : Map[String,Int64] = {')
        for key, fingerprint in weaknesses(args.catalog):
            print(f'  "{key}": {fingerprint}L,')
        print('}')
