"""Offline RPM resolution, identity and locked-byte regressions."""
import copy
import gzip
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_policy import ROOT, module

artifacts = module('artifacts')


def records(arch):
    architecture = artifacts.ARCHES[arch][0]
    result = []
    for name, source in artifacts.RUNTIME_RPMS.items():
        version, release = '1.2', '3.el9'
        filename = f'{name}-{version}-{release}.{architecture}.rpm'
        result.append(dict(name=name, architecture=architecture,
                           nevra=f'{name}-0:{version}-{release}.{architecture}', filename=filename,
                           url=artifacts.repositories(arch)['baseos'] + f'Packages/{name[0]}/{filename}',
                           sha256=artifacts.digest(b'rpm'), size=3,
                           source_rpm=f'{source}-{version}-{release}.src.rpm'))
    return result


def metadata(arch):
    packages = []
    for item in records(arch):
        name = item['name']
        packages.append(f'''<package><name>{name}</name><arch>{item['architecture']}</arch>
            <version epoch="0" ver="1.2" rel="3.el9"/>
            <checksum type="sha256">{item['sha256']}</checksum><size package="3"/>
            <location href="Packages/{name[0]}/{item['filename']}"/>
            <format><rpm:sourcerpm>{item['source_rpm']}</rpm:sourcerpm></format></package>''')
    return ('<metadata xmlns="http://linux.duke.edu/metadata/common" '
            'xmlns:rpm="http://linux.duke.edu/metadata/rpm">' + ''.join(packages) + '</metadata>').encode()


class RpmLocks(unittest.TestCase):
    def test_strict_lock_identity_both_architectures(self):
        lock = json.loads((ROOT / 'artifacts/neo4j.lock.json').read_text())
        for arch in artifacts.ARCHES:
            lock['architectures'][arch]['rpms'] = records(arch)
        artifacts.validate(lock)
        for arch in artifacts.ARCHES:
            for field, value in [('name', 'unknown'), ('architecture', 'noarch'),
                                 ('nevra', 'glibc-1.2-3.el9.x86_64'), ('filename', '../glibc.rpm'),
                                 ('url', 'https://example.invalid/glibc.rpm'),
                                 ('source_rpm', 'unrelated-1.2-3.el9.src.rpm'),
                                 ('size', 0), ('size', True), ('sha256', 'bad')]:
                broken = copy.deepcopy(lock)
                broken['architectures'][arch]['rpms'][0][field] = value
                with self.subTest(arch=arch, field=field, value=value), self.assertRaises(ValueError):
                    artifacts.validate(broken)
            for replacement in [records(arch)[1:], records(arch) + [records(arch)[0]]]:
                broken = copy.deepcopy(lock)
                broken['architectures'][arch]['rpms'] = replacement
                with self.assertRaises(ValueError):
                    artifacts.validate(broken)

    def test_resolver_checks_metadata_before_returning_records(self):
        for arch, (architecture, _) in artifacts.ARCHES.items():
            for change in ['valid', 'source', 'size', 'url', 'checksum', 'missing', 'duplicate', 'repo-checksum']:
                primary = metadata(arch)
                if change == 'source':
                    primary = primary.replace(b'glibc-1.2-3.el9.src.rpm', b'other-1.2-3.el9.src.rpm')
                elif change == 'size':
                    primary = primary.replace(b'package="3"', b'package="0"')
                elif change == 'url':
                    primary = primary.replace(b'Packages/g/', b'../')
                elif change == 'checksum':
                    primary = primary.replace(b'type="sha256"', b'type="sha1"')
                elif change in ('missing', 'duplicate'):
                    start = primary.index(b'<package>')
                    end = primary.index(b'</package>') + len(b'</package>')
                    package = primary[start:end]
                    primary = primary.replace(package, b'' if change == 'missing' else package * 2)
                raw = gzip.compress(primary)
                checksum = '0' * 64 if change == 'repo-checksum' else artifacts.digest(raw)
                repomd = f'''<repomd xmlns="http://linux.duke.edu/metadata/repo"><data type="primary">
                    <location href="repodata/primary.xml.gz"/><checksum type="sha256">{checksum}</checksum>
                    </data></repomd>'''.encode()
                with self.subTest(arch=arch, change=change), patch.object(artifacts, 'get', side_effect=[repomd, raw]):
                    if change == 'valid':
                        self.assertEqual(artifacts.resolve_rpms(architecture), records(arch))
                    else:
                        with self.assertRaises(ValueError):
                            artifacts.resolve_rpms(architecture)

    def test_download_size_and_digest_are_independent_requirements(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(artifacts, 'ROOT', Path(temp)):
            item = records('amd64')[0]
            with patch.object(artifacts, 'get', return_value=b'rpm'):
                artifacts.download(item)
            with self.assertRaisesRegex(ValueError, 'size mismatch'):
                artifacts.download(item | {'size': 4})
            cache = Path(temp) / '.cache/artifacts' / item['sha256']
            cache.write_bytes(b'bad')
            with self.assertRaisesRegex(ValueError, 'SHA-256 mismatch'):
                artifacts.download(item)

    def test_acquisition_checks_actual_source_and_nevra(self):
        for arch in artifacts.ARCHES:
            item = records(arch)[0]
            expected = item['nevra'] + '\n' + item['source_rpm']
            for actual in [expected, expected.replace('glibc-', 'other-', 1), expected + '.wrong']:
                with self.subTest(arch=arch, actual=actual), patch.object(artifacts.subprocess, 'check_output', return_value=actual):
                    if actual == expected:
                        artifacts.verify_rpm_identity(item, Path('rpm'), Path('db'))
                    else:
                        with self.assertRaises(ValueError):
                            artifacts.verify_rpm_identity(item, Path('rpm'), Path('db'))
