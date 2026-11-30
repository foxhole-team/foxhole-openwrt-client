#!/usr/bin/env python3
"""Build the interactive launchers after the signed router bundle is finalized."""

import argparse
import hashlib
import json
import re
import subprocess
import textwrap
from pathlib import Path


def digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-repo', type=Path, required=True)
    parser.add_argument('--bundle-dir', type=Path, required=True)
    parser.add_argument('--output-dir', type=Path, required=True)
    args = parser.parse_args()

    def source(path: str) -> bytes:
        return subprocess.check_output(['git', '-C', str(args.source_repo), 'show', f'HEAD:{path}'])

    commit = subprocess.check_output(
        ['git', '-C', str(args.source_repo), 'rev-parse', 'HEAD'], text=True
    ).strip()
    version = source('config/release-version.txt').decode().strip()
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version):
        parser.error('Release source contains an invalid version')

    manifest = (args.bundle_dir / 'SHA256SUMS').read_bytes()
    installer = (args.bundle_dir / 'install.sh').read_bytes()
    installer_hash = digest(installer)
    pins = re.findall(rb'^([0-9a-f]{64})  install\.sh$', manifest, re.M)
    if pins != [installer_hash.encode()] or installer != source('install.sh'):
        parser.error('Router installer differs from the release source or bundle manifest')

    license_bytes = source('package/foxhole-openwrt-client/root/usr/share/foxhole/license-agreement.json')
    agreement = json.loads(license_bytes)
    if agreement.get('schema') != 1 or not isinstance(agreement.get('version'), int):
        parser.error('Unsupported license agreement schema')

    def license_text(language: str, wrapped: bool = False) -> str:
        locale = agreement['locales'][language]
        word = 'версия' if language == 'ru' else 'version'
        body = locale['body']
        if wrapped:
            body = '\n\n'.join(textwrap.fill(paragraph, width=74, break_long_words=False,
                                           break_on_hyphens=False) for paragraph in body.split('\n\n'))
        return f'{locale["title"]} ({word} {agreement["version"]})\n\n{body}'

    match = re.search(rb"cat <<'FOXHOLE_LICENSE_V1'\n(.*?)\nFOXHOLE_LICENSE_V1", installer, re.S)
    if not match or match.group(1) != license_text('en').encode():
        parser.error('Router license differs from the agreement shown by the launchers')
    license_hash = digest(match.group(1) + b'\n')
    router = source('tools/interactive-installer/src/router-session.sh').decode().rstrip()
    if (len(router.encode()) + 1500) * 4 // 3 > 26000:
        parser.error('Router session exceeds the Windows SSH command line budget')

    substitution = {
        'RELEASE': 'v' + version,
        'MANIFEST_SHA256': digest(manifest),
        'INSTALLER_SHA256': installer_hash,
        'LICENSE_SHA256': license_hash,
        'LICENSE_EN': license_text('en', wrapped=True),
        'LICENSE_RU': license_text('ru', wrapped=True),
        'ROUTER_SCRIPT': router,
    }
    products = {}
    for suffix, encoding in (('sh', 'utf-8'), ('ps1', 'utf-8-sig')):
        script = source(f'tools/interactive-installer/src/desktop.{suffix}.in').decode()
        for token, value in substitution.items():
            marker = f'@@{token}@@'
            if script.count(marker) != 1:
                parser.error(f'Expected one {marker} marker in {suffix} template')
            script = script.replace(marker, value)
        if re.search(r'@@[A-Z_]+@@', script):
            parser.error(f'Unresolved marker in {suffix} template')
        products[f'foxhole-openwrt-interactive-install.{suffix}'] = script.encode(encoding)

    args.output_dir.mkdir()
    for name, content in products.items():
        path = args.output_dir / name
        path.write_bytes(content)
        path.chmod(0o755 if path.suffix == '.sh' else 0o644)
    (args.output_dir / 'desktop-SHA256SUMS').write_text(
        ''.join(f'{digest(content)}  {name}\n' for name, content in products.items()), encoding='ascii'
    )
    receipt = {
        'schema': 1,
        'repository': 'foxhole-team/foxhole-openwrt-client',
        'sourceCommit': commit,
        'releaseTag': substitution['RELEASE'],
        'manifestSha256': substitution['MANIFEST_SHA256'],
        'installerSha256': installer_hash,
        'licenseSha256': license_hash,
        'licenseVersion': agreement['version'],
    }
    (args.output_dir / 'desktop-release.json').write_text(json.dumps(receipt, indent=2) + '\n')


if __name__ == '__main__':
    main()
