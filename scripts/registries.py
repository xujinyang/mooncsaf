"""Reproduce the two offline constants from local IANA and MITRE downloads."""
import csv
import io
from pathlib import Path
import re
import sys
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


if __name__ == '__main__':
    print('let registered = "' + languages(Path(sys.argv[1])) + '"')
    print('let cwe_labels : Map[String,Int64] = {')
    for key, fingerprint in weaknesses(Path(sys.argv[2])):
        print(f'  "{key}": {fingerprint}L,')
    print('}')
