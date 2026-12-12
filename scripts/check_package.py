"""Audit the actual MoonBit source package and test it outside this checkout."""
import hashlib
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = {
    'examples/assets.json': '1a1dec6423c323650c08f5d319c86f1cedc5a8619e1d5ae40c845a993abed873',
    'examples/csaf.json': '0034b1af7d599cea578815584ca80fadf7d0c5d78ffaeb22f2092c1815621c5d',
    'examples/openvex.json': 'e208c64a13a765690aa6e7b01473076a2e35128a55288b0d52eb8d8fa2a42de5',
}
REQUIRED = {
    'moon.mod', 'moon.pkg', 'LICENSE', 'THIRD_PARTY_NOTICES.md',
    'README.md', 'README_ZH.md', 'README.mbt.md', 'AGENTS.md', 'CHANGELOG.md',
    'CONTRIBUTING.md', 'docs/benchmarks.md', 'docs/conformance.md', 'docs/design.md',
    'docs/verification.log', 'scripts/build-cli.sh', 'scripts/bench_vendor.py',
    'scripts/check_baseline.py', 'scripts/check_package.py', 'scripts/model.py',
    'scripts/oasis_suite.py', 'scripts/registries.py', 'scripts/run_oasis_harness.py',
    'scripts/smoke_cli.py', *EXAMPLES,
}
SOURCE = re.compile(r'(?:(?:benchmarks|cmd/csaf_check|cpe23|csaf|openvex|triage)/)?'
                    r'(?:[a-z0-9_]+\.mbt|pkg\.generated\.mbti|moon\.pkg)')


def expected_files():
    tracked = set(subprocess.check_output(['git', 'ls-files', '-z'], cwd=ROOT,
                                          text=True).rstrip('\0').split('\0'))
    expected = REQUIRED | {name for name in tracked if SOURCE.fullmatch(name)}
    if expected - tracked:
        raise ValueError(f'Untracked or missing release files: {sorted(expected - tracked)}')
    for name in expected:
        path = ROOT / name
        if path.resolve() != path or not path.is_file():
            raise ValueError(f'Missing or linked source file: {name}')
    for name, digest in EXAMPLES.items():
        if hashlib.sha256((ROOT / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f'Unreviewed example: {name}')
    notices = (ROOT / 'THIRD_PARTY_NOTICES.md').read_text(encoding='utf-8')
    grant = re.search(r'^> (CWE™ .+)$', notices, re.M)
    if (not grant or hashlib.sha256(grant[1].encode()).hexdigest() !=
            '2dca537ddf436e65a8bdfb81b98b49124d805a05f705b9103ab41279ffba6f06' or
            not all(term in notices for term in ('Copyright © 2006–2026, The MITRE Corporation.',
                                                 'CC0 1.0', 'iana.org/help/licensing-terms',
                                                 'cwe.mitre.org/about/termsofuse.html', 'FIRST.ORG'))):
        raise ValueError('Missing or changed third-party notices; review the terms')
    return expected


def check_names(label, names, expected):
    if len(names) != len(set(names)):
        raise ValueError(f'{label}: duplicate entries')
    if set(names) != expected:
        raise ValueError(f'{label}: missing {sorted(expected - set(names))}, '
                         f'unexpected {sorted(set(names) - expected)}')


def package(*options):
    result = subprocess.run(['moon', 'package', *options], cwd=ROOT, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if result.returncode:
        raise ValueError(result.stdout)
    lines = result.stdout.splitlines()
    if not lines or not lines[-1].startswith('Package to '):
        raise ValueError(f'Unknown moon package output: {result.stdout}')
    archive = Path(lines.pop().removeprefix('Package to ')).resolve()
    if archive.parent != ROOT / '_build/publish' or archive.suffix != '.zip':
        raise ValueError(f'Unexpected package location: {archive}')
    start = lines.index('Check passed') + 1
    print('\n'.join(lines[:start]))
    return lines[start:], archive


def unpack(archive, expected, destination):
    with zipfile.ZipFile(archive) as package_zip:
        check_names('ZIP', package_zip.namelist(), expected)
        for entry in package_zip.infolist():
            name = entry.filename
            if not stat.S_ISREG(entry.external_attr >> 16):
                raise ValueError(f'Not a regular ZIP member: {name}')
            source = ROOT / name
            if entry.file_size != source.stat().st_size or package_zip.read(entry) != source.read_bytes():
                raise ValueError(f'ZIP bytes differ from checkout: {name}')
        package_zip.extractall(destination)
    print(f'{len(expected)} reviewed entries, all bytes match; ZIP SHA-256 '
          f'{hashlib.sha256(archive.read_bytes()).hexdigest()}')


def native_tests(folder, selection, count):
    proc = subprocess.run(['moon', 'test', selection, '--target', 'native', '--deny-warn'],
                          cwd=folder, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    print(proc.stdout, end='')
    if proc.returncode or f'Total tests: {count}, passed: {count}, failed: 0.' not in proc.stdout:
        raise ValueError(f'Expected {count} passing tests for {selection}')


def consumer(workspace, library):
    manifest = (library / 'moon.mod').read_text(encoding='utf-8')
    fields = dict(re.findall(r'^(name|version|license)\s*=\s*"([^"]+)"', manifest, re.M))
    name, version = fields['name'], fields['version']
    if fields['license'] != 'Apache-2.0' or 'Apache License' not in (library / 'LICENSE').read_text():
        raise ValueError('Module and project license must agree')
    print(f'Local consumer of {name}@{version} (workspace, not registry)')
    probe = workspace / 'consumer'
    probe.mkdir()
    (workspace / 'moon.work').write_text('members = ["./library", "./consumer"]\n')
    (probe / 'moon.mod').write_text(f'name = "package_probe"\nimport {{ "{name}@{version}" }}\n')
    (probe / 'moon.pkg').write_text(
        f'import {{ "{name}" @base, "{name}/csaf", "{name}/cpe23", '
        f'"{name}/openvex", "{name}/triage" }} for "test"\n')
    (probe / 'public_test.mbt').write_text('''///|
test "public API from extracted sources" {
  assert_true(@base.decode("{}") is Ok(_))
  assert_false(@csaf.validate("{}").valid())
  assert_false(@openvex.validate("{}").valid())
  assert_eq(@cpe23.parse("cpe:/a:example").uri(), "cpe:/a:example")
  assert_true(@triage.reconcile([], []) is Ok([]))
}
''')
    native_tests(workspace, 'consumer', 1)


def main():
    expected = expected_files()
    listed, planned = package('--list')
    check_names('moon package --list', listed, expected)
    (ROOT / '_build/package-list.txt').write_text('\n'.join(listed) + '\n', encoding='utf-8')
    _, archive = package()
    if archive != planned:
        raise ValueError('Package destination changed between runs')
    print(archive)
    with tempfile.TemporaryDirectory(prefix='mooncsaf-package-') as folder:
        workspace = Path(folder)
        library = workspace / 'library'
        unpack(archive, expected, library)
        subprocess.run(['moon', 'check', '--target', 'all', '--deny-warn'], cwd=library, check=True)
        native_tests(library, 'README.mbt.md', 3)
        consumer(workspace, library)


if __name__ == '__main__':
    try:
        main()
    except (OSError, KeyError, ValueError, subprocess.SubprocessError, zipfile.BadZipFile) as error:
        sys.exit(f'Package rejected: {error}')
