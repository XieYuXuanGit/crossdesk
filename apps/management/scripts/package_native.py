#!/usr/bin/env python3
"""Package only fresh, probed CI role outputs; never include local profiles."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import zipfile

repo = Path(__file__).resolve().parents[3]
distribution = repo / 'apps/management/distribution'
runtime = {'cross.exe', 'slint_cpp.dll', 'wgc_plugin.dll'}
agent_runtime = runtime | {'cross_service.exe', 'cross_session_helper.exe',
    'cross_privacy_cursor_helper.exe', 'cross_privacy_window.dll', 'cross-agent-identity.exe'}

def package(staging: Path, output: Path, role: str, revision: str):
    source = staging / role
    original = json.loads((source / 'manifest.json').read_text(encoding='utf-8-sig'))
    if original.get('role') != role or original.get('source_revision') != revision or original.get('remote_clients_ready') is not False:
        raise ValueError('Unprobed role or revision mismatch')
    files = {}
    for name in sorted(agent_runtime if role == 'agent' else runtime):
        file = source / name
        if file.is_symlink() or not file.is_file():
            raise ValueError('Missing runtime: ' + name)
        files[name] = file
    for name in ('LICENSE.txt', 'PREVIEW-ONLY.txt'):
        files[name] = source / name
    for folder in ('docs', 'usbmmidd_v2') if role == 'agent' else ('docs',):
        for file in (source / folder).rglob('*'):
            if file.is_symlink(): raise ValueError('Symlink in native payload')
            if file.is_file(): files[file.relative_to(source).as_posix()] = file
    if role == 'agent':
        for file in distribution.iterdir():
            if file.is_file() and file.suffix in ('.ps1', '.cmd', '.txt'):
                files[file.name] = file
        if 'usbmmidd_v2/x64/usbmmIdd.dll' not in files:
            raise ValueError('Missing signed headless display driver payload')
    entries = []
    for name, file in sorted(files.items()):
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._/-]{0,240}', name) or any(p in ('', '.', '..') or p.endswith('.') or re.match(r'(?i)^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)', p) for p in name.split('/')):
            raise ValueError('Unsafe package path')
        entries.append({'path': name, 'bytes': file.stat().st_size,
                        'sha256': hashlib.sha256(file.read_bytes()).hexdigest()})
    manifest = {'kind':'native-role-preview', 'role':role,
        'remote_clients_ready':False, 'source_revision':revision,
        'source_url':'https://github.com/XieYuXuanGit/crossdesk/tree/'+revision,
        'files':entries}
    output.mkdir(parents=True, exist_ok=True)
    archive = output / (role + '.zip')
    with zipfile.ZipFile(archive, 'w', zipfile.ZIP_DEFLATED) as z:
        for name, file in sorted(files.items()): z.write(file, name)
        z.writestr('manifest.json', json.dumps(manifest, ensure_ascii=True, indent=2)+'\n')
    with zipfile.ZipFile(archive) as z:
        if z.testzip() is not None: raise ValueError('ZIP CRC verification failed')
        for file in entries:
            if hashlib.sha256(z.read(file['path'])).hexdigest() != file['sha256']:
                raise ValueError('ZIP payload hash mismatch')
    return hashlib.sha256(archive.read_bytes()).hexdigest()+'  '+archive.name

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--staging', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    revision = subprocess.check_output(['git','rev-parse','HEAD'], cwd=repo, text=True).strip()
    hashes = [package(args.staging, args.output, role, revision) for role in ('controller','agent')]
    (args.output / 'SHA256SUMS').write_text('\n'.join(hashes)+'\n', encoding='ascii')
    print('Verified development controller and agent packages:', args.output)
