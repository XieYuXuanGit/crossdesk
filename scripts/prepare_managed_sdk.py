#!/usr/bin/env python3
"""Apply the reviewed managed transport patch to the pinned MiniRTC checkout.
Already-applied patches are accepted; conflicting local changes are never reset.
"""
from pathlib import Path
import subprocess
root = Path(__file__).resolve().parents[1]
sdk = root / 'deps/submodules/minirtc'
patch = root / 'deps/patches/minirtc-managed.patch'
def check(*args):
    return subprocess.run(['git', '-C', str(sdk), 'apply', *args, str(patch)],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).returncode == 0
if check('--reverse', '--check'):
    print('Managed MiniRTC patch already applied')
elif check('--check'):
    subprocess.run(['git', '-C', str(sdk), 'apply', str(patch)], check=True)
    print('Managed MiniRTC patch applied')
else:
    raise SystemExit('Managed MiniRTC patch conflicts with this checkout; inspect local changes before rebuilding.')
