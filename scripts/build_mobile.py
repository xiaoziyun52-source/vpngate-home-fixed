#!/usr/bin/env python3
"""Build a slim mobile Mihomo config from a gateway/merged config.

Clean-room implementation, written from scratch for this package.

Approach: conservative *text* transformation with the standard library
only (no PyYAML dependency is assumed). The input is split into
top-level YAML sections; desktop/gateway-only sections are dropped and
everything else is kept verbatim, so proxy entries (including
``dialer-proxy`` chains and inline OpenVPN material) survive untouched.

Dropped top-level sections (desktop/gateway-only or secret-bearing):
  listeners            gateway SS entry points (+ their passwords) must
                       not be re-exposed by a phone
  external-controller / external-controller-tls / external-controller-cors
  external-ui / external-ui-name / external-ui-url
  secret               controller secret must not travel to mobile
  allow-lan / bind-address
  port / socks-port / redir-port / tproxy-port / mixed-port
  tun / sniffer / profile / experimental / interface-name / routing-mark

Also dropped: ``dns.listen`` (desktop DNS listener) and, inside
proxies/proxy-groups, ``interface-name`` / ``routing-mark`` lines
(desktop NIC binding). Unknown top-level sections are kept (listed in
the summary) rather than silently discarded.

Limitations (stated, not hidden):
- This is not a full YAML parser. Anchors/aliases, flow-style top-level
  mappings, and multi-document files are not understood; the transform
  assumes the block style this skill's templates/generator emit.
  Validate the result with ``mihomo -t`` or a real client import
  before relying on it. Not end-to-end tested on a phone client.
- It does not shrink the node list, rewrite rules, or translate
  Mihomo-only fields for non-Mihomo clients (Surge/Stash/etc. differ).
- ``--drop-rules`` removes rules/rule-providers for a minimal import;
  the client then needs its own rule set or a manual MATCH.

Output is written atomically with mode 0600 (it can contain node
credentials). On any error an existing output file is left untouched.
No real credential is generated or embedded by this script.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import tempfile
from pathlib import Path

DROP_SECTIONS = {
    "listeners",
    "external-controller",
    "external-controller-tls",
    "external-controller-cors",
    "external-ui",
    "external-ui-name",
    "external-ui-url",
    "secret",
    "allow-lan",
    "bind-address",
    "port",
    "socks-port",
    "redir-port",
    "tproxy-port",
    "mixed-port",
    "tun",
    "sniffer",
    "profile",
    "experimental",
    "interface-name",
    "routing-mark",
}

# Nested keys dropped inside proxies / proxy-groups entries.
DROP_NESTED_KEYS = {"interface-name", "routing-mark"}
NESTED_DROP_SECTIONS = {"proxies", "proxy-groups"}

TOP_KEY_RE = re.compile(r"^([A-Za-z0-9_-]+):(?:\s|$)")
NESTED_KEY_RE = re.compile(r"^(\s+)([A-Za-z0-9_-]+):(?:\s|$)")

HEADER = """\
# 移动端精简配置（由 scripts/build_mobile.py 文本变换生成）
# 已去掉桌面/网关专属段：listeners、external-controller、secret、tun 等。
# 限制：非完整 YAML 解析；导入前请用 mihomo -t 或真机客户端验证。未实测。
# 本文件可能含节点凭据：权限 0600，不要入库/外传。
"""


class MobileBuildError(Exception):
    pass


def split_sections(text: str) -> list[tuple[str | None, list[str]]]:
    """Split into (top-level key or None for preamble, lines)."""
    sections: list[tuple[str | None, list[str]]] = [(None, [])]
    for line in text.splitlines():
        m = TOP_KEY_RE.match(line)
        if m and not line.startswith((" ", "\t", "#")):
            sections.append((m.group(1), [line]))
        else:
            sections[-1][1].append(line)
    return sections


def _drop_nested(lines: list[str], keys: set[str]) -> list[str]:
    """Drop `key:` lines (any indent) plus their more-indented children."""
    out: list[str] = []
    skip_indent: int | None = None
    for line in lines:
        if skip_indent is not None:
            stripped = line.strip()
            indent = len(line) - len(line.lstrip(" "))
            if stripped and indent <= skip_indent:
                skip_indent = None
            else:
                continue
        m = NESTED_KEY_RE.match(line)
        if m and m.group(2) in keys:
            skip_indent = len(m.group(1))
            continue
        out.append(line)
    return out


def transform(text: str, drop_rules: bool = False) -> tuple[str, dict]:
    """Return (mobile_yaml_text, summary). Raises MobileBuildError."""
    if "\n---" in text or text.startswith("---"):
        raise MobileBuildError(
            "multi-document YAML (---) is not supported by the text transform"
        )
    drop = set(DROP_SECTIONS)
    if drop_rules:
        drop |= {"rules", "rule-providers"}

    kept: list[str] = []
    dropped: list[str] = []
    body: list[str] = []
    has_proxies = has_groups = has_providers = False

    for key, lines in split_sections(text):
        if key is None:
            continue  # preamble comments are replaced by HEADER
        if key in drop:
            dropped.append(key)
            continue
        kept.append(key)
        has_proxies |= key == "proxies"
        has_groups |= key == "proxy-groups"
        has_providers |= key == "proxy-providers"
        if key in NESTED_DROP_SECTIONS:
            lines = _drop_nested(lines, DROP_NESTED_KEYS)
        elif key == "dns":
            lines = _drop_nested(lines, {"listen"})
        # Trim trailing blank lines of the section; re-add one separator.
        while lines and not lines[-1].strip():
            lines.pop()
        body.extend(lines)
        body.append("")

    if not (has_proxies or has_groups or has_providers):
        raise MobileBuildError(
            "input has no proxies / proxy-groups / proxy-providers section; "
            "refusing to write an empty mobile config"
        )
    out = HEADER + "\n".join(body).rstrip() + "\n"
    return out, {"kept": kept, "dropped": dropped}


def atomic_write_0600(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=path.name + ".", suffix=".tmp")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, path)
        os.chmod(path, 0o600)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


SAMPLE = """\
# sample gateway config (placeholders only)
mixed-port: 7890
allow-lan: true
external-controller: 127.0.0.1:9090
secret: PLACEHOLDER-SECRET
mode: rule
log-level: info
dns:
  enable: true
  listen: 127.0.0.1:1053
  enhanced-mode: fake-ip
listeners:
  - name: ss-auto-in
    type: shadowsocks
    listen: 0.0.0.0
    port: 8388
    password: PLACEHOLDER-PASSWORD
    proxy: "家宽出口"
tun:
  enable: true
proxies:
  - name: "HOME-US-01"
    type: openvpn
    server: 203.0.113.11
    port: 1194
    proto: udp
    interface-name: eth0
    dialer-proxy: "前置"
proxy-groups:
  - name: "家宽出口"
    type: fallback
    proxies:
      - "HOME-US-01"
rules:
  - MATCH,家宽出口
"""


def self_test() -> int:
    checks = []

    def check(name, cond):
        checks.append((name, bool(cond)))
        print(f"{'PASS' if cond else 'FAIL'} build_mobile self-test: {name}")

    out, summary = transform(SAMPLE)
    check("listeners dropped", "listeners:" not in out and "ss-auto-in" not in out)
    check("listener password not carried over", "PLACEHOLDER-PASSWORD" not in out)
    check("secret dropped", "PLACEHOLDER-SECRET" not in out and "\nsecret:" not in out)
    check("external-controller dropped",
          "\nexternal-controller:" not in out and "127.0.0.1:9090" not in out)
    check("mixed-port/allow-lan/tun dropped",
          all(k not in out for k in ("mixed-port", "allow-lan", "\ntun:")))
    check("dns.listen dropped, dns kept",
          "listen: 127.0.0.1:1053" not in out and "enhanced-mode: fake-ip" in out)
    check("proxies kept verbatim", '"HOME-US-01"' in out and "203.0.113.11" in out)
    check("dialer-proxy chain kept", 'dialer-proxy: "前置"' in out)
    check("nested interface-name dropped", "interface-name" not in out)
    check("groups and rules kept", "家宽出口" in out and "MATCH,家宽出口" in out)
    check("summary lists kept/dropped",
          "proxies" in summary["kept"] and "listeners" in summary["dropped"])

    out2, _ = transform(SAMPLE, drop_rules=True)
    check("--drop-rules removes rules", "MATCH,家宽出口" not in out2)

    try:
        transform("mode: rule\nlog-level: info\n")
        check("no-proxy input refused", False)
    except MobileBuildError:
        check("no-proxy input refused", True)

    with tempfile.TemporaryDirectory() as td:
        target = Path(td) / "mobile.yaml"
        target.write_text("old\n", encoding="utf-8")
        atomic_write_0600(target, out)
        check("output written", "HOME-US-01" in target.read_text(encoding="utf-8"))
        check("output mode 0600", (target.stat().st_mode & 0o777) == 0o600)
        check("no temp files left", sorted(p.name for p in Path(td).iterdir()) == ["mobile.yaml"])

    failed = [n for n, ok in checks if not ok]
    print(f"build_mobile self-test: {len(checks) - len(failed)}/{len(checks)} passed")
    return 1 if failed else 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="网关/合并配置 -> 移动端精简配置（保守文本变换，无 PyYAML 依赖）"
    )
    parser.add_argument("--in", dest="input", help="input YAML (gateway/merged config)")
    parser.add_argument("--out", dest="output", help="output mobile YAML (written 0600)")
    parser.add_argument("--drop-rules", action="store_true",
                        help="also drop rules/rule-providers (client supplies its own)")
    parser.add_argument("--self-test", action="store_true", help="offline self-test and exit")
    args = parser.parse_args(argv)

    if args.self_test:
        return self_test()
    if not args.input or not args.output:
        parser.error("--in and --out are required (or use --self-test)")

    src, dst = Path(args.input), Path(args.output)
    if src.resolve() == dst.resolve():
        parser.error("--in and --out must be different files")
    try:
        text = src.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"error: cannot read {src}: {exc}", file=sys.stderr)
        return 1
    try:
        out, summary = transform(text, drop_rules=args.drop_rules)
    except MobileBuildError as exc:
        print(f"error: {exc} (existing output untouched)", file=sys.stderr)
        return 1
    atomic_write_0600(dst, out)
    print(f"wrote {dst} (0600)")
    print(f"kept sections: {', '.join(summary['kept']) or '-'}")
    print(f"dropped sections: {', '.join(summary['dropped']) or '-'}")
    print("未实测：导入前请用 mihomo -t 或真机客户端验证。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
