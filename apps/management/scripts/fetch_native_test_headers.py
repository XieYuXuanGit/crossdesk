#!/usr/bin/env python3
"""Fetch exact headers used by the native protocol test build (hash checked)."""
import hashlib
from pathlib import Path
import sys
import urllib.request

HEADERS = (
    ('nlohmann/json.hpp', 'https://raw.githubusercontent.com/nlohmann/json/v3.11.3/single_include/nlohmann/json.hpp', '9bea4c8066ef4a1c206b2be5a36302f8926f7fdc6087af5d20b417d0cf103ea6'),
    ('httplib.h', 'https://raw.githubusercontent.com/yhirose/cpp-httplib/v0.26.0/httplib.h', '4a42da28ce477d06f53942c172197d3b83b4fe42b7e37b8af78c70e063c06da7'),
)
root = Path(sys.argv[1]).resolve()
for name, url, digest in HEADERS:
    target = root / name
    data = target.read_bytes() if target.exists() else b''
    if hashlib.sha256(data).hexdigest() != digest:
        with urllib.request.urlopen(url, timeout=60) as response:
            data = response.read(2 * 1024 * 1024)
    if hashlib.sha256(data).hexdigest() != digest:
        raise SystemExit(f'Header checksum mismatch: {name}')
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    print(f'Verified {name}')
