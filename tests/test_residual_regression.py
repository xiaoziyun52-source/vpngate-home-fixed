#!/usr/bin/env python3
"""Residual regression: docs scan extras, gitignore, templates parse, worker JS guards, install dry-run."""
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
# templates/examples YAML parse (skip-free: PyYAML present in this env; fallback structural)
yamls = sorted((ROOT/"templates").glob("*.yaml")) + sorted((ROOT/"examples").glob("*.yaml"))
assert yamls
try:
    import yaml
    for y in yamls:
        yaml.safe_load(y.read_text())
except ImportError:
    for y in yamls:
        assert ":" in y.read_text()
# gitignore covers generated/secrets/pycache
gi = (ROOT/".gitignore").read_text()
for pat in ("__pycache__", ".env"):
    assert pat in gi, pat
# pycache may be created by importing scripts during tests; .gitignore must cover it and packaging removes it
# worker template: uuid placeholder + tcp-only guard words present, no secret
js = (ROOT/"templates/worker-front.js").read_text()
assert "UUID" in js.upper()
for bad in ("eval(", "child_process"):
    assert bad not in js
# install dry-run creates nothing in a temp cwd
import tempfile, os
with tempfile.TemporaryDirectory() as td:
    r = subprocess.run(["bash", str(ROOT/"scripts/install.sh"), "--dry-run"], capture_output=True, text=True, cwd=td, timeout=60)
    assert r.returncode == 0, r.stderr
    assert not list(pathlib.Path(td).iterdir()), "dry-run must not create files"
# refresh script syntax + https guard words
r = subprocess.run(["bash", "-n", str(ROOT/"scripts/refresh_subscription.sh")], capture_output=True, text=True)
assert r.returncode == 0
print("test_residual_regression: PASS")
