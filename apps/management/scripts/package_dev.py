#!/usr/bin/env python3
"""Build a development package; deliberately does not contain remote clients."""
import argparse, hashlib, json, os, shutil, subprocess, tempfile, zipfile
from datetime import datetime, timezone
from pathlib import Path

parser=argparse.ArgumentParser()
parser.add_argument('--go',default='go')
args=parser.parse_args()
repo=Path(__file__).resolve().parents[3]
app=repo/'apps/management'
def run(command,cwd=repo,env=None):
    return subprocess.check_output(command,cwd=cwd,env=env,text=True)
if run(['git','status','--porcelain']).strip():
    raise SystemExit('Commit reviewed source first; development packages must record a clean revision.')
revision=run(['git','rev-parse','HEAD']).strip()
subprocess.run(['npm','ci','--no-fund'],cwd=app/'web',check=True)
subprocess.run(['npm','run','build'],cwd=app/'web',check=True)
out=repo/'dist';out.mkdir(exist_ok=True)
name='cross-management-dev-'+revision[:8]+'-'+datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')
with tempfile.TemporaryDirectory(prefix='.management-',dir=out) as temporary:
    root=Path(temporary)/name;root.mkdir()
    targets=[('darwin','cross-management','darwin-amd64/cross-management'),
             ('linux','cross-management','linux-amd64/cross-management'),
             ('windows','cross-management','windows-components/cross-management.exe'),
             ('windows','cross-tpm-check','windows-components/cross-tpm-check.exe'),
             ('windows','cross-agent-identity','windows-components/cross-agent-identity.exe'),
             ('windows','cross-tpm-bridge','windows-components/cross-tpm-bridge.exe')]
    for platform,target,relative in targets:
        destination=root/relative;destination.parent.mkdir(parents=True,exist_ok=True)
        env=dict(os.environ,GOOS=platform,GOARCH='amd64',CGO_ENABLED='0')
        subprocess.run([args.go,'build','-trimpath','-o',str(destination),'./cmd/'+target],cwd=app/'server',env=env,check=True)
    shutil.copytree(app/'web/dist',root/'web')
    shutil.copy2(app/'README.md',root/'README.md')
    shutil.copy2(repo/'LICENSE',root/'LICENSE.txt')
    shutil.copytree(repo/'docs/managed-platform',root/'docs')
    (root/'NOT-A-REMOTE-CLIENT.txt').write_text('Development management API and TPM components only.\nWindows controller/agent installers and native client integration are not implemented in this package.\nDo not distribute it as a working remote-control client.\n',encoding='utf-8')
    notices=root/'third-party-licenses';notices.mkdir()
    raw=run([args.go,'list','-m','-json','all'],cwd=app/'server');decoder=json.JSONDecoder()
    while raw.strip():
        module,offset=decoder.raw_decode(raw.lstrip());raw=raw.lstrip()[offset:]
        if module.get('Main') or not module.get('Dir'):continue
        for source in Path(module['Dir']).iterdir():
            if source.is_file() and source.name.upper().startswith(('LICENSE','COPYING','NOTICE')):
                shutil.copy2(source,notices/(module['Path'].replace('/','_')+'_'+source.name))
    for source in (app/'web/node_modules').glob('**/LICENSE*'):
        if source.is_file():shutil.copy2(source,notices/('npm_'+str(source.relative_to(app/'web/node_modules')).replace('/','_')))
    files=[]
    for file in sorted(root.rglob('*')):
        if file.is_file():files.append({'path':file.relative_to(root).as_posix(),'bytes':file.stat().st_size,'sha256':hashlib.sha256(file.read_bytes()).hexdigest()})
    manifest={'kind':'management-development-preview','source_revision':revision,'remote_clients_ready':False,'windows_tpm_positive_verified':False,'private_signaling_protocol_implemented':True,'windows_identity_helper_implemented':True,'files':files}
    (root/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    archive=out/(name+'.zip')
    with zipfile.ZipFile(archive,'w',zipfile.ZIP_DEFLATED) as package:
        for file in root.rglob('*'):
            if file.is_file():package.write(file,arcname=name+'/'+file.relative_to(root).as_posix())
    with zipfile.ZipFile(archive) as package:
        if package.testzip() is not None:raise RuntimeError('ZIP verification failed')
        for file in files:
            if hashlib.sha256(package.read(name+'/'+file['path'])).hexdigest()!=file['sha256']:raise RuntimeError('Payload hash mismatch')
    sha=hashlib.sha256(archive.read_bytes()).hexdigest()
    archive.with_suffix('.zip.sha256').write_text(sha+'  '+archive.name+'\n')
    print('VERIFIED_DEVELOPMENT_PACKAGE='+str(archive))
