#!/usr/bin/env python3
"""Mobile: transform drops listeners/tun/secret, keeps proxies/groups, real generate + YAML parse."""
from __future__ import annotations
import importlib.util, pathlib, sys
ROOT = pathlib.Path(__file__).resolve().parent.parent
def load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT/rel)
    mod = importlib.util.module_from_spec(spec); sys.modules[name]=mod
    spec.loader.exec_module(mod); return mod
PEM="-----BEGIN CERTIFICATE-----\nTUlJQg==\n-----END CERTIFICATE-----\n"
KEY="-----BEGIN PRIVATE KEY-----\nTUlJQg==\n-----END PRIVATE KEY-----\n"

import os, stat, subprocess, tempfile
bm = load("bm_mob", "scripts/build_mobile.py")
out, summary = bm.transform(bm.SAMPLE)
body = "\n".join(l for l in out.splitlines() if not l.lstrip().startswith("#"))
for gone in ("listeners:", "tun:", "external-controller", "secret:", "interface-name", "allow-lan"):
    assert gone not in body, gone
assert "proxies:" in out and "proxy-groups:" in out and "rules:" in out
out2, _ = bm.transform(bm.SAMPLE, drop_rules=True)
assert "rules:" not in out2
try:
    bm.transform("---\nproxies: []\n"); raise AssertionError("multi-doc must raise")
except bm.MobileBuildError: pass
try:
    bm.transform("mixed-port: 7890\n"); raise AssertionError("empty mobile config must raise")
except bm.MobileBuildError: pass
with tempfile.TemporaryDirectory() as td:
    td = pathlib.Path(td); src = td/"in.yaml"; dst = td/"mobile.yaml"
    src.write_text(bm.SAMPLE)
    r = subprocess.run([sys.executable, str(ROOT/"scripts/build_mobile.py"), "--in", str(src), "--out", str(dst)],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert stat.S_IMODE(dst.stat().st_mode) == 0o600
    try:
        import yaml; doc = yaml.safe_load(dst.read_text()); assert doc["proxies"]
    except ImportError:
        assert "proxies:" in dst.read_text()
print("test_mobile: PASS")
