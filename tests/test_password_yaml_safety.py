#!/usr/bin/env python3
"""Password/YAML safety: quoting, injection via password/hostname/label, public host validation."""
from __future__ import annotations
import importlib.util, pathlib, sys
ROOT = pathlib.Path(__file__).resolve().parent.parent
def load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT/rel)
    mod = importlib.util.module_from_spec(spec); sys.modules[name]=mod
    spec.loader.exec_module(mod); return mod
PEM="-----BEGIN CERTIFICATE-----\nTUlJQg==\n-----END CERTIFICATE-----\n"
KEY="-----BEGIN PRIVATE KEY-----\nTUlJQg==\n-----END PRIVATE KEY-----\n"

import subprocess
hv = load("hv_pw", "scripts/harvest.py")
bp = load("bp_pw", "scripts/build_pool.py")
nasty = 'p@ss"word\\n: injected\n- evil: true # comment'
client = hv.render_client_config(label="JP入口", public_host="gw.example.com", port=443, password=nasty)
try:
    import yaml; doc = yaml.safe_load(client)
    proxies = doc["proxies"]; assert proxies[0]["password"] == nasty
    assert "evil" not in doc
except ImportError:
    assert "injected" not in client.splitlines()[0]
assert bp.q('a"b') == '"a\\"b"'
assert bp.safe_label("../../etc/passwd") .find("/") == -1
assert bp.safe_label("a b:c#d").find(":") == -1 and "#" not in bp.safe_label("a b:c#d")
# public-host validation through CLI parser (validate_args uses parser.error -> SystemExit)
parser = hv.build_parser()
for bad_host in ("bad host", "a..b", "-x.com;rm", "host/name"):
    args = parser.parse_args([f"--public-host={bad_host}", "--skip-openvpn-test"])
    try:
        hv.validate_args(args, parser); raise AssertionError(f"bad public host {bad_host!r}")
    except SystemExit: pass
args = parser.parse_args(["--public-host", "gw.example.com", "--skip-openvpn-test"])
hv.validate_args(args, parser)  # must not raise
print("test_password_yaml_safety: PASS")
