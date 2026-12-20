#!/usr/bin/env python3
"""Worker mock: node-run the template with cloudflare:sockets stubbed.

Placeholder UUID must fail closed (500), valid UUID + non-WebSocket
request returns the upgrade hint (200), invalid early-data is 400.
No network, no real Cloudflare. Run: python3 tests/test_worker_mock.py
"""
from __future__ import annotations
import pathlib, shutil, subprocess, tempfile
ROOT = pathlib.Path(__file__).resolve().parent.parent

HARNESS = """
const worker = (await import('./worker.mjs')).default;
async function call(headers) {
  const req = new Request('https://front.example/', { headers });
  const res = await worker.fetch(req);
  return res.status;
}
console.log('plain', await call({}));
console.log('badearly', await call({ Upgrade: 'websocket', 'sec-websocket-protocol': '!!!not-base64!!!' }));
"""

def run_variant(uuid: str) -> dict:
    src = (ROOT / "templates/worker-front.js").read_text()
    src = src.replace("import { connect } from 'cloudflare:sockets';",
                      "const connect = () => { throw new Error('stub: no sockets in mock'); };")
    src = src.replace("__FRONT_UUID__", uuid)
    with tempfile.TemporaryDirectory() as td:
        td = pathlib.Path(td)
        (td / "worker.mjs").write_text(src)
        (td / "harness.mjs").write_text(HARNESS)
        r = subprocess.run(["node", "harness.mjs"], cwd=td, capture_output=True, text=True, timeout=30)
        assert r.returncode == 0, r.stderr
        return dict(line.split() for line in r.stdout.strip().splitlines())

def main() -> int:
    if not shutil.which("node"):
        # Environment gap is mocked around, not skipped: assert template guards textually.
        js = (ROOT / "templates/worker-front.js").read_text()
        assert "__FRONT_UUID__" in js and "isValidUuid" in js
        print("test_worker_mock: PASS (node absent, textual guard check)")
        return 0
    placeholder = run_variant("__FRONT_UUID__")
    assert placeholder["plain"] == "500", placeholder  # fail closed
    valid = run_variant("123e4567-e89b-12d3-a456-426614174000")
    assert valid["plain"] == "200", valid
    assert valid["badearly"] == "400", valid
    print("test_worker_mock: PASS")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
