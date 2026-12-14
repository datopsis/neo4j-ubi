#!/usr/bin/env python3
"""Resolve candidate locks or acquire exact locked bytes; only refresh resolves versions."""
import argparse
import gzip
import hashlib
import json
import re
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

from ubi_repos import repositories

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / 'artifacts/neo4j.lock.json'
ARCHES = {'amd64': ('x86_64', 'x64'), 'arm64': ('aarch64', 'aarch64')}
ADOPTIUM = '3B04D753C9050D9A5D343F39843C48A565F8F04B'
REDHAT = ['567E347AD0044ADE55BA8A5F199E2F91FD431D51',
          '7E4624258C406535D56D6F135054E4A45A6340B3']
RUNTIME_RPMS = {'glibc': 'glibc', 'glibc-common': 'glibc',
                'glibc-minimal-langpack': 'glibc', 'libgcc': 'gcc', 'libstdc++': 'gcc', 'zlib': 'zlib'}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def get(url):
    if not url.startswith('https://'):
        raise ValueError('only HTTPS acquisition is allowed')
    return subprocess.check_output(['curl', '--fail', '--silent', '--show-error',
                                    '--location', '--retry', '3', '--max-time', '120',
                                    '--proto', '=https', '--proto-redir', '=https', url])


def download(item):
    cache = ROOT / '.cache/artifacts' / item['sha256']
    cache.parent.mkdir(parents=True, exist_ok=True)
    if not cache.exists():
        cache.write_bytes(get(item['url']))
    if 'size' in item and cache.stat().st_size != item['size']:
        raise ValueError(f"size mismatch: {item['url']}")
    if digest(cache.read_bytes()) != item['sha256']:
        raise ValueError(f"SHA-256 mismatch: {item['url']}")
    return cache


def key_fingerprints(path):
    output = subprocess.check_output(['gpg', '--batch', '--with-colons', '--show-keys', str(path)], text=True)
    return [line.split(':')[9] for line in output.splitlines() if line.startswith('fpr:')]


def verify_keys(lock):
    for name, expected in [('adoptium', [ADOPTIUM]), ('redhat', REDHAT)]:
        path = ROOT / f'artifacts/keys/{name}.asc'
        if digest(path.read_bytes()) != lock['keys'][name]['sha256']:
            raise ValueError(f'{name} key digest mismatch')
        if not set(expected).issubset(key_fingerprints(path)):
            raise ValueError(f'{name} publisher fingerprint mismatch')


def extract(archive, destination):
    """Reject traversal/devices; resolve internal symlinks into a regular-file tree."""
    with tempfile.TemporaryDirectory() as temp:
        staging = Path(temp)
        with tarfile.open(archive) as tar:
            for member in tar.getmembers():
                target = (staging / member.name).resolve()
                if not target.is_relative_to(staging) or not (member.isfile() or member.isdir() or member.issym()):
                    raise ValueError('unsafe archive member')
                if member.issym() and not (target.parent / member.linkname).resolve().is_relative_to(staging):
                    raise ValueError('unsafe archive link')
            # All paths checked before extraction; pinned publisher artifacts only.
            tar.extractall(staging)
        entries = list(staging.iterdir())
        if len(entries) != 1 or not entries[0].is_dir():
            raise ValueError('archive must contain one top-level directory')
        shutil.copytree(entries[0], destination, symlinks=False)


def manifest(bundle):
    files = sorted(p for p in bundle.rglob('*') if p.is_file() and p != bundle / 'SHA256SUMS')
    if any(p.is_symlink() or not (p.is_file() or p.is_dir()) for p in bundle.rglob('*')):
        raise ValueError('bundle must contain only regular files and directories')
    return ''.join(f'{digest(p.read_bytes())}  {p.relative_to(bundle)}\n' for p in files).encode()


def acquire(lock, arch, output, candidate=False):
    validate(lock)
    verify_keys(lock)
    selected = lock['architectures'][arch]
    with tempfile.TemporaryDirectory() as temp:
        temp = Path(temp)
        home = temp / 'gnupg'
        home.mkdir(mode=0o700)
        subprocess.run(['gpg', '--batch', '--homedir', str(home), '--import',
                        str(ROOT / 'artifacts/keys/adoptium.asc')], check=True, capture_output=True)
        jre = download(selected['jre'])
        signature = download(selected['jre']['signature'])
        checked = subprocess.run(['gpg', '--batch', '--homedir', str(home), '--status-fd=1',
                                  '--verify', str(signature), str(jre)], check=True, capture_output=True, text=True)
        if f'[GNUPG:] VALIDSIG {ADOPTIUM} ' not in checked.stdout:
            raise ValueError('JRE signature did not match the pinned publisher')
        bundle = temp / 'bundle'
        bundle.mkdir()
        extract(download(lock['neo4j']), bundle / 'neo4j')
        extract(jre, bundle / 'jre')
        # JNA normally unpacks executable code into HOME/.cache. Materialize
        # the architecture's verified library on the immutable image instead,
        # so every writable application mount can remain noexec.
        jars = list((bundle / 'neo4j/lib').glob('jna-*.jar'))
        if len(jars) != 1:
            raise ValueError('expected exactly one upstream JNA jar')
        member = 'com/sun/jna/linux-' + {'amd64': 'x86-64', 'arm64': 'aarch64'}[arch] + '/libjnidispatch.so'
        with zipfile.ZipFile(jars[0]) as jar:
            native = jar.read(member)
        record = {'jar': jars[0].name, 'member': member, 'sha256': digest(native)}
        if candidate:
            selected['jna'] = record
        elif selected['jna'] != record:
            raise ValueError('JNA native library differs from lock')
        (bundle / 'neo4j/native').mkdir()
        library = bundle / 'neo4j/native/libjnidispatch.so'
        library.write_bytes(native)
        library.chmod(0o444)
        # No optional plugins/products are shipped. Retain upstream notices.
        for name in ('labs', 'products'):
            shutil.rmtree(bundle / 'neo4j' / name, ignore_errors=True)
        (bundle / 'rpms').mkdir()
        rpmdb = temp / 'rpmdb'
        subprocess.run(['rpm', '--dbpath', str(rpmdb), '--initdb'], check=True)
        subprocess.run(['rpm', '--dbpath', str(rpmdb), '--import', str(ROOT / 'artifacts/keys/redhat.asc')], check=True)
        for item in selected['rpms']:
            path = download(item)
            check = subprocess.check_output(['rpmkeys', '--dbpath', str(rpmdb), '--checksig', str(path)], text=True)
            if 'signatures OK' not in check or 'NOT OK' in check:
                raise ValueError('RPM publisher signature verification failed')
            verify_rpm_identity(item, path, rpmdb)
            shutil.copyfile(path, bundle / 'rpms' / item['filename'])
        content = manifest(bundle)
        if not candidate and digest(content) != selected['bundle_sha256']:
            raise ValueError('extracted bundle manifest differs from lock')
        (bundle / 'SHA256SUMS').write_bytes(content)
        if output.exists():
            shutil.rmtree(output)
        shutil.copytree(bundle, output)
        return digest(content)


def verify_rpm_identity(item, path, rpmdb):
    actual = subprocess.check_output(['rpm', '--dbpath', str(rpmdb), '-qp', '--qf',
                                     '%{NAME}-%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\n%{SOURCERPM}',
                                     str(path)], text=True)
    if actual != item['nevra'] + '\n' + item['source_rpm']:
        raise ValueError('RPM NEVRA or source RPM mismatch')


def validate_rpm(item, arch):
    name = item['name']
    if name not in RUNTIME_RPMS:
        raise ValueError('unexpected runtime RPM')
    architecture = ARCHES[arch][0]
    match = re.fullmatch(re.escape(name) + r'-(\d+):([A-Za-z0-9._+~^]+)-([A-Za-z0-9._+~^]+)\.'
                         + re.escape(architecture), item['nevra'])
    if not match or item['architecture'] != architecture:
        raise ValueError('invalid RPM NEVRA or architecture')
    _, version, release = match.groups()
    filename = f'{name}-{version}-{release}.{architecture}.rpm'
    if item['filename'] != filename or item['url'] != repositories(arch)['baseos'] + f'Packages/{name[0]}/{filename}':
        raise ValueError('RPM must use its exact UBI BaseOS URL and filename')
    if item['source_rpm'] != f'{RUNTIME_RPMS[name]}-{version}-{release}.src.rpm':
        raise ValueError('unexpected source RPM')
    if type(item['size']) is not int or item['size'] <= 0:
        raise ValueError('invalid RPM size')
    if not re.fullmatch('[a-f0-9]{64}', item['sha256']):
        raise ValueError('invalid RPM SHA-256')


def validate(lock):
    if lock['schema'] != 1 or lock['neo4j']['license'] != 'GPL-3.0-or-later':
        raise ValueError('unsupported schema or non-Community licence')
    if set(lock['architectures']) != set(ARCHES):
        raise ValueError('both architectures required')
    if not re.fullmatch(r'\d{4}\.\d{2}\.\d+', lock['neo4j']['version']):
        raise ValueError('invalid Neo4j version')
    if lock['neo4j']['url'] != f"https://dist.neo4j.org/neo4j-community-{lock['neo4j']['version']}-unix.tar.gz":
        raise ValueError('only Community distribution is permitted')
    for role, name in [('builder', 'ubi-minimal'), ('runtime', 'ubi-micro')]:
        if not re.fullmatch(rf'registry.access.redhat.com/ubi9/{name}:9\.8@sha256:[0-9a-f]{{64}}', lock['bases'][role]['reference']):
            raise ValueError('UBI 9.8 digest pin required')
        if set(lock['bases'][role]['platforms']) != set(ARCHES):
            raise ValueError('both base platforms required')
    def walk(value):
        if isinstance(value, dict):
            for key, item in value.items():
                if key.endswith('sha256') and not re.fullmatch('[a-f0-9]{64}', item):
                    raise ValueError('invalid SHA-256')
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)
    walk(lock)
    for arch, item in lock['architectures'].items():
        if item['jre']['signer'] != ADOPTIUM:
            raise ValueError('unexpected JRE publisher identity')
        if {p['name'] for p in item['rpms']} != set(RUNTIME_RPMS) or len(item['rpms']) != len(RUNTIME_RPMS):
            raise ValueError('unexpected runtime RPM set')
        for rpm in item['rpms']:
            validate_rpm(rpm, arch)


def base(name):
    url = f'https://registry.access.redhat.com/v2/ubi9/{name}/manifests/9.8'
    request = urllib.request.Request(url, headers={'Accept': 'application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.index.v1+json'})
    with urllib.request.urlopen(request, timeout=60) as response:
        raw = response.read()
        sha = 'sha256:' + digest(raw)
        if response.headers['Docker-Content-Digest'] != sha:
            raise ValueError('base registry digest mismatch')
    entries = json.loads(raw)['manifests']
    platforms = {}
    for arch in ARCHES:
        matches = [x for x in entries if x['platform']['architecture'] == arch and x['platform']['os'] == 'linux']
        if len(matches) != 1:
            raise ValueError('base index lacks unique architecture')
        platforms[arch] = matches[0]['digest']
    return {'reference': f'registry.access.redhat.com/ubi9/{name}:9.8@{sha}', 'platforms': platforms}


def resolve_rpms(architecture):
    arch = next(key for key, value in ARCHES.items() if value[0] == architecture)
    url = repositories(arch)['baseos']
    ns = {'r': 'http://linux.duke.edu/metadata/repo', 'c': 'http://linux.duke.edu/metadata/common',
          'rpm': 'http://linux.duke.edu/metadata/rpm'}
    root = ET.fromstring(get(url + 'repodata/repomd.xml'))
    data = root.find("r:data[@type='primary']", ns)
    raw = get(url + data.find('r:location', ns).attrib['href'])
    if data.find('r:checksum', ns).attrib['type'] != 'sha256' or digest(raw) != data.find('r:checksum', ns).text:
        raise ValueError('repository metadata digest mismatch')
    packages = ET.fromstring(gzip.decompress(raw))
    result = []
    for name in RUNTIME_RPMS:
        matches = [p for p in packages if p.find('c:name', ns).text == name and p.find('c:arch', ns).text == architecture]
        if len(matches) != 1:
            raise ValueError(f'expected one current RPM for {name}; review repository metadata')
        p = matches[0]
        v = p.find('c:version', ns).attrib
        href = p.find('c:location', ns).attrib['href']
        if p.find('c:checksum', ns).attrib['type'] != 'sha256':
            raise ValueError('RPM metadata requires SHA-256')
        result.append({'name': name, 'architecture': architecture,
                       'nevra': f"{name}-{v['epoch']}:{v['ver']}-{v['rel']}.{architecture}",
                       'url': url + href, 'filename': href.split('/')[-1],
                       'sha256': p.find('c:checksum', ns).text,
                       'size': int(p.find('c:size', ns).attrib['package']),
                       'source_rpm': p.find('c:format/rpm:sourcerpm', ns).text})
        validate_rpm(result[-1], arch)
    return result


def refresh(version, output):
    url = f'https://dist.neo4j.org/neo4j-community-{version}-unix.tar.gz'
    lock = {'schema': 1, 'neo4j': {'version': version, 'url': url,
            'sha256': get(url + '.sha256').decode().split()[0],
            'license': 'GPL-3.0-or-later', 'verification': 'digest-only; no detached tarball signature published'},
            'bases': {role: base(name) for role, name in [('builder', 'ubi-minimal'), ('runtime', 'ubi-micro')]},
            'keys': {name: {'sha256': digest((ROOT / f'artifacts/keys/{name}.asc').read_bytes())}
                     for name in ('redhat', 'adoptium')}, 'architectures': {}}
    for arch, (rpm_arch, java_arch) in ARCHES.items():
        metadata = json.loads(get(f'https://api.adoptium.net/v3/assets/latest/25/hotspot?architecture={java_arch}&image_type=jre&os=linux'))[0]
        p = metadata['binary']['package']
        signature = get(p['signature_link'])
        lock['architectures'][arch] = {'jre': {'version': metadata['release_name'], 'url': p['link'], 'sha256': p['checksum'],
                                             'signature': {'url': p['signature_link'], 'sha256': digest(signature)},
                                             'signer': ADOPTIUM},
                                      'rpms': resolve_rpms(rpm_arch), 'bundle_sha256': '0' * 64}
    for arch in ARCHES:
        with tempfile.TemporaryDirectory() as temp:
            lock['architectures'][arch]['bundle_sha256'] = acquire(lock, arch, Path(temp) / 'bundle', candidate=True)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(lock, indent=2) + '\n')
    print(f'Candidate written to {output}; review it, no commit or approval was created.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['validate', 'fetch', 'refresh'])
    parser.add_argument('--lock', type=Path, default=LOCK)
    parser.add_argument('--arch', choices=ARCHES)
    parser.add_argument('--version')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if args.command == 'refresh':
        refresh(args.version or json.loads(args.lock.read_text())['neo4j']['version'], args.output or ROOT / 'candidates/neo4j.lock.json')
    else:
        lock = json.loads(args.lock.read_text())
        validate(lock)
        verify_keys(lock)
        if args.command == 'fetch':
            if not args.arch:
                parser.error('--arch required')
            acquire(lock, args.arch, args.output or ROOT / '.artifact-bundle' / args.arch)


if __name__ == '__main__':
    main()
