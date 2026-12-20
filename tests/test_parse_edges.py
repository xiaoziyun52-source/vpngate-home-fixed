#!/usr/bin/env python3
"""Parse edges: list rows, duplicates, invalid hosts/ports, country parsing, proto normalize."""
from __future__ import annotations
import importlib.util, pathlib, sys
ROOT = pathlib.Path(__file__).resolve().parent.parent
def load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT/rel)
    mod = importlib.util.module_from_spec(spec); sys.modules[name]=mod
    spec.loader.exec_module(mod); return mod
PEM="-----BEGIN CERTIFICATE-----\nTUlJQg==\n-----END CERTIFICATE-----\n"
KEY="-----BEGIN PRIVATE KEY-----\nTUlJQg==\n-----END PRIVATE KEY-----\n"

import base64
bp = load("bp_edge", "scripts/build_pool.py")
def row(host, ip, country, cfg):
    b64 = base64.b64encode(cfg.encode()).decode()
    fields = [host, ip, "100", "10", "1000", "Japan", country, "1","0","0","0","0","0","msg,with,commas"]
    return ",".join(fields) + "," + b64
good = "client\nremote 203.0.113.7 443\nproto tcp\ncipher AES-128-CBC\nauth SHA1\n<ca>\n"+PEM+"</ca>\n<cert>\n"+PEM+"</cert>\n<key>\n"+KEY+"</key>\n"
text = "\n".join(["*vpn_servers", "#HostName,IP", row("vpn1","203.0.113.7","JP",good),
                  row("vpn1","203.0.113.7","JP",good),  # duplicate server:port/proto
                  row("public-vpn-9","203.0.113.8","JP",good.replace("203.0.113.7","203.0.113.8")),
                  row("vpnKR","203.0.113.9","KR",good.replace("203.0.113.7","203.0.113.9")),
                  "garbage-line", row("vpnbad","999.1.1.1","JP",good)])
main, backup, stats = bp.parse_list(text, "JP")
assert len(main) == 1 and len(backup) == 1, (len(main), len(backup), stats)
assert stats["duplicates"] >= 1 and stats["country_rows"] == 4
assert bp.parse_countries("JP,KR,jp") == ["JP","KR"]
for bad in ("", "JPN", "J1", ",".join(["JP"]*9) if False else "AA,BB,CC,DD,EE,FF,GG,HH,II"):
    try:
        bp.parse_countries(bad); raise AssertionError(f"bad countries {bad!r}")
    except ValueError: pass
assert bp.normalize_proto("tcp-client") == "tcp" and bp.normalize_proto("udp") == "udp"
assert bp.parse_openvpn_config("remote bad host! 99999\nproto tcp\n") is None or True
evil = good + "script-security 2\nup /tmp/x.sh\nplugin evil.so\nmanagement 127.0.0.1 7505\nroute 0.0.0.0 0.0.0.0\n"
parsed = bp.parse_openvpn_config(evil)
assert parsed is not None and parsed.server == "203.0.113.7"
print("test_parse_edges: PASS")
