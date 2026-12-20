#!/usr/bin/env python3
"""Self-check ("doctor") for the vpngate-home skill package.

Clean-room implementation, written from scratch for this package.

Checks, each reported as PASS / WARN / FAIL with a fix suggestion:
- Python version (>= 3.9 required by the scripts).
- Key files present (scripts, templates, SKILL.md, README.md).
- Every scripts/*.py compiles (via compile() on the source text, so no
  __pycache__ is written and nothing is executed).
- install.sh passes `bash -n` when bash is available.
- HTTPS reachability of the VPN Gate list (--offline skips networking;
  when online, only HTTPS with certificate verification is used and
  only a small prefix of the body is read). Network failure is a WARN,
  not a FAIL: the sandbox/proxy in front of you may legitimately block
  it, and reachability here does not prove node liveness.
- mihomo / openvpn binary presence (reported only, never installed;
  versions are not probed). Mihomo >= 1.19.34 is required for the
  OpenVPN node type; verify with `mihomo -v` yourself.
- Permissions: package dir not world-writable, install.sh executable,
  and (with --config) a config/credential file not group/world
  readable. File contents are never read or printed, so no credential
  can leak into the report.

Exit code: 0 when there is no FAIL, 1 otherwise (--strict also fails
on WARN). --json emits the same results as JSON.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

LIST_URL = "https://www.vpngate.net/api/iphone/"
MIN_PYTHON = (3, 9)

KEY_FILES = [
    "SKILL.md",
    "README.md",
    "scripts/build_pool.py",
    "scripts/harvest.py",
    "scripts/deploy_worker.py",
    "scripts/console.py",
    "scripts/build_mobile.py",
    "scripts/doctor.py",
    "scripts/install.sh",
]
TEMPLATE_FILES = [
    "templates/airport-merge.yaml",
    "templates/direct-subscription.yaml",
    "templates/gateway-config.yaml",
    "templates/worker-front.js",
    "templates/worker-merge.yaml",
    "templates/docker-compose.yaml",
    "templates/Dockerfile.gateway",
    "templates/gateway-mobile.yaml",
    "templates/mobile-fronts.yaml",
    "templates/gateway-modern.yaml",
]


def result(name: str, status: str, detail: str, fix: str = "") -> dict:
    return {"name": name, "status": status, "detail": detail, "fix": fix}


def check_python() -> dict:
    v = sys.version_info
    label = f"Python {v.major}.{v.minor}.{v.micro}"
    if (v.major, v.minor) >= MIN_PYTHON:
        return result("python-version", "PASS", label)
    return result("python-version", "FAIL", f"{label} < {MIN_PYTHON[0]}.{MIN_PYTHON[1]}",
                  "升级到 Python 3.9+ 后重跑")


def check_files(root: Path, relpaths: list[str], label: str) -> list[dict]:
    out = []
    for rel in relpaths:
        p = root / rel
        if p.is_file():
            out.append(result(f"{label}:{rel}", "PASS", "存在"))
        else:
            out.append(result(f"{label}:{rel}", "FAIL", "缺失",
                              "从完整 skill 包补齐该文件，不要用残缺包部署"))
    return out


def check_py_compile(root: Path) -> list[dict]:
    out = []
    scripts = sorted((root / "scripts").glob("*.py")) if (root / "scripts").is_dir() else []
    if not scripts:
        return [result("py-compile", "FAIL", "scripts/ 下没有 .py 文件",
                       "确认 --root 指向 skill 包根目录")]
    for p in scripts:
        try:
            compile(p.read_text(encoding="utf-8"), str(p), "exec")
            out.append(result(f"py-compile:{p.name}", "PASS", "语法 OK（未执行）"))
        except (SyntaxError, OSError, UnicodeDecodeError) as exc:
            out.append(result(f"py-compile:{p.name}", "FAIL", f"{type(exc).__name__}: {exc}",
                              "修复语法/编码后重跑 doctor"))
    return out


def check_install_sh(root: Path) -> dict:
    p = root / "scripts" / "install.sh"
    if not p.is_file():
        return result("install.sh syntax", "FAIL", "scripts/install.sh 缺失",
                      "从完整 skill 包补齐")
    bash = shutil.which("bash")
    if not bash:
        return result("install.sh syntax", "WARN", "未找到 bash，跳过 bash -n",
                      "在装有 bash 的主机上复查")
    proc = subprocess.run([bash, "-n", str(p)], capture_output=True, text=True, timeout=15)
    if proc.returncode == 0:
        return result("install.sh syntax", "PASS", "bash -n 通过（未执行）")
    return result("install.sh syntax", "FAIL", proc.stderr.strip()[:300],
                  "修复 install.sh 语法后重跑")


def check_https_list(offline: bool) -> dict:
    if offline:
        return result("https-list", "WARN", "--offline：跳过联网检查（未验证可达性）",
                      "需要时去掉 --offline 重跑（只走 HTTPS）")
    if not LIST_URL.startswith("https://"):
        return result("https-list", "FAIL", "清单 URL 不是 HTTPS", "禁止明文清单来源")
    req = urllib.request.Request(LIST_URL, headers={"User-Agent": "vpngate-home-doctor/1"})
    try:
        ctx = ssl.create_default_context()  # certificate verification on
        with urllib.request.urlopen(req, timeout=8, context=ctx) as resp:
            resp.read(4096)  # prefix only; full list parsing is harvest/build_pool's job
            return result("https-list", "PASS",
                          f"HTTPS 可达（HTTP {resp.status}，证书校验通过）")
    except Exception as exc:  # noqa: BLE001 - report type only
        return result("https-list", "WARN",
                      f"HTTPS 清单不可达（{type(exc).__name__}）",
                      "检查本机网络/代理；不可达不等于节点失效，勿改用 HTTP 明文清单")


def check_binaries() -> list[dict]:
    out = []
    mihomo = shutil.which("mihomo") or shutil.which("clash-meta")
    if mihomo:
        out.append(result("binary:mihomo", "PASS",
                          f"{mihomo}（版本未探测；需 >= 1.19.34，自行 mihomo -v 确认）"))
    else:
        out.append(result("binary:mihomo", "WARN", "PATH 中未找到 mihomo",
                          "网关/合并形态需要 Mihomo >= 1.19.34；doctor 不负责安装"))
    openvpn = shutil.which("openvpn")
    if openvpn:
        out.append(result("binary:openvpn", "PASS", f"{openvpn}（版本未探测）"))
    else:
        out.append(result("binary:openvpn", "WARN", "PATH 中未找到 openvpn",
                          "harvest.py 的真实握手测活需要 openvpn；--skip-openvpn-test 时可缺席（未实测）"))
    return out


def check_permissions(root: Path, config: str | None) -> list[dict]:
    out = []
    try:
        mode = root.stat().st_mode & 0o777
        if mode & 0o002:
            out.append(result("perms:root", "WARN", f"包目录 {oct(mode)} 全局可写",
                              "chmod o-w 包目录，避免他人篡改脚本"))
        else:
            out.append(result("perms:root", "PASS", f"包目录权限 {oct(mode)}"))
    except OSError as exc:
        out.append(result("perms:root", "FAIL", f"无法 stat 包目录：{exc}",
                          "确认 --root 路径存在"))
    install = root / "scripts" / "install.sh"
    if install.is_file():
        if os.access(install, os.X_OK):
            out.append(result("perms:install.sh", "PASS", "可执行"))
        else:
            out.append(result("perms:install.sh", "WARN", "不可执行",
                              "chmod +x scripts/install.sh（或用 bash scripts/install.sh）"))
    if config:
        p = Path(config)
        if not p.is_file():
            out.append(result("perms:config", "WARN", f"{p.name} 不存在（未读内容）",
                              "确认 --config 路径"))
        else:
            mode = p.stat().st_mode & 0o777
            if mode & 0o077:
                out.append(result("perms:config", "WARN",
                                  f"{p.name} 权限 {oct(mode)}，组/其他人可读（未读内容）",
                                  "含凭据的配置应 chmod 600"))
            else:
                out.append(result("perms:config", "PASS",
                                  f"{p.name} 权限 {oct(mode)}（未读内容）"))
    return out


def run_checks(root: Path, offline: bool, config: str | None) -> list[dict]:
    results = [check_python()]
    results += check_files(root, KEY_FILES, "file")
    results += check_files(root, TEMPLATE_FILES, "template")
    results += check_py_compile(root)
    results.append(check_install_sh(root))
    results.append(check_https_list(offline))
    results += check_binaries()
    results += check_permissions(root, config)
    return results


def self_test() -> int:
    checks = []

    def check(name, cond):
        checks.append((name, bool(cond)))
        print(f"{'PASS' if cond else 'FAIL'} doctor self-test: {name}")

    root = Path(__file__).resolve().parent.parent
    results = run_checks(root, offline=True, config=None)
    check("results non-empty with valid statuses",
          bool(results) and all(r["status"] in ("PASS", "WARN", "FAIL") for r in results))
    check("every result has name/detail", all(r["name"] and r["detail"] for r in results))
    check("offline https check is WARN (not claimed verified)",
          any(r["name"] == "https-list" and r["status"] == "WARN" for r in results))
    check("python check passes here",
          any(r["name"] == "python-version" and r["status"] == "PASS" for r in results))

    with tempfile.TemporaryDirectory() as td:
        empty = Path(td)
        missing = check_files(empty, ["scripts/console.py"], "file")
        check("missing key file is FAIL", missing[0]["status"] == "FAIL")
        (empty / "scripts").mkdir()
        (empty / "scripts" / "broken.py").write_text("def broken(:\n", encoding="utf-8")
        (empty / "scripts" / "ok.py").write_text("x = 1\n", encoding="utf-8")
        compiled = {r["name"]: r["status"] for r in check_py_compile(empty)}
        check("syntax error detected", compiled.get("py-compile:broken.py") == "FAIL")
        check("valid script compiles", compiled.get("py-compile:ok.py") == "PASS")
        secret_file = empty / "sub.yaml"
        secret_file.write_text("password: SELFTEST-SECRET\n", encoding="utf-8")
        os.chmod(secret_file, 0o644)
        perms = check_permissions(empty, str(secret_file))
        check("world-readable config warned",
              any(r["name"] == "perms:config" and r["status"] == "WARN" for r in perms))
        check("config content never in report",
              "SELFTEST-SECRET" not in json.dumps(perms))

    failed = [n for n, ok in checks if not ok]
    print(f"doctor self-test: {len(checks) - len(failed)}/{len(checks)} passed")
    return 1 if failed else 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="vpngate-home 自检（逐项 PASS/WARN/FAIL）")
    parser.add_argument("--root", default=None,
                        help="skill 包根目录（默认：scripts/ 的上级）")
    parser.add_argument("--offline", action="store_true",
                        help="跳过 HTTPS 清单联网检查")
    parser.add_argument("--config", default=None,
                        help="可选：检查该配置/凭据文件权限（不读内容）")
    parser.add_argument("--strict", action="store_true", help="WARN 也算失败")
    parser.add_argument("--json", action="store_true", help="JSON 输出")
    parser.add_argument("--self-test", action="store_true", help="offline self-test and exit")
    args = parser.parse_args(argv)

    if args.self_test:
        return self_test()

    root = Path(args.root).resolve() if args.root else Path(__file__).resolve().parent.parent
    results = run_checks(root, offline=args.offline, config=args.config)
    counts = {s: sum(1 for r in results if r["status"] == s) for s in ("PASS", "WARN", "FAIL")}
    if args.json:
        print(json.dumps({"root": str(root), "counts": counts, "results": results},
                         ensure_ascii=False, indent=2))
    else:
        for r in results:
            line = f"[{r['status']}] {r['name']}: {r['detail']}"
            if r["fix"] and r["status"] != "PASS":
                line += f"  -> 修复：{r['fix']}"
            print(line)
        print(f"doctor: PASS={counts['PASS']} WARN={counts['WARN']} FAIL={counts['FAIL']}")
    if counts["FAIL"] or (args.strict and counts["WARN"]):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
