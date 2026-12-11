#!/usr/bin/env python3
"""Deploy the vpngate-front Cloudflare Worker (VLESS over WebSocket + TLS).

The Worker is the FRONT proxy in Mihomo: OpenVPN-over-TCP nodes use it as
their dialer-proxy, so Mihomo speaks VLESS/WS/TLS to Cloudflare and the
Worker dials the VPN Gate node over plain TCP. Only TCP is supported;
UDP OpenVPN nodes cannot use this front.

Credentials:
  * API token:  environment variable CF_API_TOKEN only (never a CLI flag,
    never printed; log/error output is redacted).
  * Account ID: --account-id or environment variable CF_ACCOUNT_ID.
  Create a scoped token in the Cloudflare dashboard (Workers Scripts: Edit,
  plus Workers Routes / Zone: Read if binding a custom domain). Do not paste
  the token into chat, files, or shell history shared with anyone.

Examples:
  # Validate everything and print the plan + FRONT fragment, no token needed:
  python3 deploy_worker.py --dry-run --domain front.example.com

  # Real deploy bound to a custom domain:
  CF_API_TOKEN=... CF_ACCOUNT_ID=... \\
      python3 deploy_worker.py --domain front.example.com

  # Real deploy on the account's workers.dev subdomain instead:
  CF_API_TOKEN=... CF_ACCOUNT_ID=... \\
      python3 deploy_worker.py --enable-workers-dev

Standard library only. All API calls go to https://api.cloudflare.com/client/v4
with TLS certificate verification.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

API_BASE = "https://api.cloudflare.com/client/v4"
UUID_PLACEHOLDER = "__FRONT_UUID__"
DOMAIN_PLACEHOLDER = "__FRONT_DOMAIN__"
# Fixed, safely-in-the-past compatibility date (a future date is rejected by
# the API). Bump occasionally; the Worker uses no dated behaviour flags.
COMPATIBILITY_DATE = "2025-01-01"
DEFAULT_NAME = "vpngate-front"
MODULE_FILENAME = "worker-front.js"

UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
SCRIPT_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
ACCOUNT_ID_RE = re.compile(r"^[0-9a-fA-F]{32}$")
HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z]{2,63}$"
)


class DeployError(Exception):
    """A user-facing failure; message must already be token-free."""


# --------------------------------------------------------------------------
# Validation / redaction helpers (covered by --self-test)
# --------------------------------------------------------------------------

def is_valid_uuid(value: str) -> bool:
    return bool(UUID_RE.match(value or ""))


def normalize_uuid(value: str) -> str:
    if not is_valid_uuid(value):
        raise DeployError(
            f"invalid UUID {value!r}: expected canonical form "
            "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
        )
    return str(uuid.UUID(value))


def validate_script_name(name: str) -> str:
    if not SCRIPT_NAME_RE.match(name or ""):
        raise DeployError(
            f"invalid Worker name {name!r}: lowercase letters, digits, "
            "'-' and '_' only, starting with a letter or digit"
        )
    return name


def validate_domain(domain: str) -> str:
    domain = (domain or "").strip().lower().rstrip(".")
    if not HOSTNAME_RE.match(domain):
        raise DeployError(
            f"invalid domain {domain!r}: expected a bare hostname like "
            "front.example.com (no scheme, port, or path)"
        )
    return domain


def validate_account_id(account_id: str) -> str:
    if not ACCOUNT_ID_RE.match(account_id or ""):
        raise DeployError(
            "invalid Cloudflare account ID: expected 32 hex characters "
            "(dashboard -> Workers & Pages -> Account ID)"
        )
    return account_id


def validate_api_url(url: str) -> str:
    """Only ever talk to the real Cloudflare API over HTTPS."""
    parsed = urllib.parse.urlparse(url)
    if (
        parsed.scheme != "https"
        or parsed.hostname != "api.cloudflare.com"
        or not parsed.path.startswith("/client/v4/")
    ):
        raise DeployError(f"refusing non-Cloudflare-API URL: {url!r}")
    return url


def redact(text: str, token: str | None = None) -> str:
    """Strip the API token (and anything Bearer-shaped) from output."""
    if token:
        text = text.replace(token, "***REDACTED***")
    text = re.sub(
        r"(?i)(authorization\s*[:=]\s*bearer\s+)\S+", r"\1***REDACTED***", text
    )
    text = re.sub(r"(?i)(bearer\s+)[A-Za-z0-9._\-]{8,}", r"\1***REDACTED***", text)
    return text


# --------------------------------------------------------------------------
# Template handling
# --------------------------------------------------------------------------

def default_template_path() -> Path:
    return Path(__file__).resolve().parent.parent / "templates" / MODULE_FILENAME


def render_worker_source(template_path: Path, front_uuid: str) -> str:
    try:
        source = template_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise DeployError(f"cannot read template {template_path}: {exc}") from exc
    if UUID_PLACEHOLDER not in source:
        raise DeployError(
            f"template {template_path} has no {UUID_PLACEHOLDER} placeholder; "
            "refusing to deploy a Worker whose UUID was not substituted"
        )
    rendered = source.replace(UUID_PLACEHOLDER, front_uuid)
    if UUID_PLACEHOLDER in rendered or front_uuid not in rendered:
        raise DeployError("UUID substitution into the template failed")
    return rendered


def front_fragment(domain: str, front_uuid: str) -> str:
    """Mihomo FRONT proxy fragment to paste into the client config."""
    return (
        "proxies:\n"
        "  - name: FRONT\n"
        "    type: vless\n"
        f"    server: {domain}\n"
        "    port: 443\n"
        f"    uuid: {front_uuid}\n"
        "    network: ws\n"
        "    tls: true\n"
        f"    servername: {domain}\n"
        "    udp: false\n"
        "    ws-opts:\n"
        '      path: "/?ed=2048"\n'
        "      headers:\n"
        f"        Host: {domain}\n"
    )


REMINDERS = (
    "Reminders:\n"
    "  - FRONT is only a dialer-proxy for the OpenVPN nodes; do NOT put it\n"
    "    in any speed-test / url-test / fallback group.\n"
    "  - The UUID is the password to this proxy. Keep the fragment private;\n"
    "    anyone with it has an open TCP proxy on your Cloudflare account.\n"
    "  - TCP only: nodes behind FRONT must be OpenVPN over TCP; UDP nodes\n"
    "    cannot pass through this Worker.\n"
)


# --------------------------------------------------------------------------
# Cloudflare API client (stdlib urllib, TLS verification on)
# --------------------------------------------------------------------------

class CloudflareClient:
    def __init__(self, token: str, account_id: str) -> None:
        self._token = token
        self.account_id = account_id
        self._ssl_context = ssl.create_default_context()  # verifies certs

    def request(
        self,
        method: str,
        path: str,
        *,
        json_body: dict | None = None,
        raw_body: bytes | None = None,
        content_type: str | None = None,
    ) -> dict:
        url = validate_api_url(f"{API_BASE}{path}")
        headers = {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/json",
        }
        data = raw_body
        if json_body is not None:
            data = json.dumps(json_body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        elif content_type:
            headers["Content-Type"] = content_type

        request = urllib.request.Request(
            url, data=data, headers=headers, method=method
        )
        try:
            with urllib.request.urlopen(
                request, timeout=30, context=self._ssl_context
            ) as response:
                payload = response.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")
            raise DeployError(
                redact(
                    f"Cloudflare API {method} {path} failed "
                    f"(HTTP {exc.code}): {self._summarize(detail)}",
                    self._token,
                )
            ) from exc
        except urllib.error.URLError as exc:
            raise DeployError(
                redact(
                    f"Cloudflare API {method} {path} unreachable: {exc.reason}",
                    self._token,
                )
            ) from exc

        try:
            parsed = json.loads(payload) if payload else {}
        except json.JSONDecodeError as exc:
            raise DeployError(
                redact(
                    f"Cloudflare API {method} {path} returned non-JSON: "
                    f"{payload[:200]!r}",
                    self._token,
                )
            ) from exc
        if isinstance(parsed, dict) and parsed.get("success") is False:
            raise DeployError(
                redact(
                    f"Cloudflare API {method} {path} failed: "
                    f"{self._summarize(payload)}",
                    self._token,
                )
            )
        return parsed if isinstance(parsed, dict) else {"result": parsed}

    @staticmethod
    def _summarize(payload: str) -> str:
        """Pull Cloudflare's error messages out of a response body."""
        try:
            parsed = json.loads(payload)
        except (json.JSONDecodeError, TypeError):
            return payload[:300]
        errors = parsed.get("errors") if isinstance(parsed, dict) else None
        if errors:
            parts = []
            for err in errors:
                if isinstance(err, dict):
                    parts.append(f"[{err.get('code')}] {err.get('message')}")
                else:
                    parts.append(str(err))
            return "; ".join(parts)
        return payload[:300]


def build_upload_body(source: str) -> tuple[bytes, str]:
    """Multipart body for the Workers script upload (ES module syntax).

    PUT /accounts/{id}/workers/scripts/{name} with a `metadata` JSON part
    (main_module + compatibility_date, no bindings needed) and the module
    part itself as application/javascript+module.
    """
    boundary = f"----vpngate-front-{uuid.uuid4().hex}"
    metadata = json.dumps(
        {
            "main_module": MODULE_FILENAME,
            "compatibility_date": COMPATIBILITY_DATE,
        }
    )
    parts = [
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="metadata"\r\n'
        "Content-Type: application/json\r\n\r\n"
        f"{metadata}\r\n",
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{MODULE_FILENAME}"; '
        f'filename="{MODULE_FILENAME}"\r\n'
        "Content-Type: application/javascript+module\r\n\r\n"
        f"{source}\r\n",
        f"--{boundary}--\r\n",
    ]
    return "".join(parts).encode("utf-8"), f"multipart/form-data; boundary={boundary}"


def find_zone_id(client: CloudflareClient, domain: str) -> str:
    """Find the zone owning `domain` by trying progressively shorter names."""
    labels = domain.split(".")
    for i in range(len(labels) - 1):
        candidate = ".".join(labels[i:])
        query = urllib.parse.urlencode({"name": candidate})
        result = client.request("GET", f"/zones?{query}").get("result") or []
        for zone in result:
            if zone.get("name") == candidate and zone.get("id"):
                return zone["id"]
    raise DeployError(
        f"no Cloudflare zone found for {domain}: the domain's zone must be "
        "in this account and the token needs Zone: Read"
    )


def deploy(
    *,
    name: str,
    domain: str | None,
    enable_workers_dev: bool,
    source: str,
    account_id: str,
    token: str,
) -> str:
    """Upload the Worker and bind a route; returns the public hostname."""
    client = CloudflareClient(token, account_id)
    body, content_type = build_upload_body(source)
    print(f"Uploading Worker '{name}' (compatibility_date {COMPATIBILITY_DATE})...")
    client.request(
        "PUT",
        f"/accounts/{account_id}/workers/scripts/{name}",
        raw_body=body,
        content_type=content_type,
    )
    print("Worker script uploaded.")

    hostname = domain
    if domain:
        zone_id = find_zone_id(client, domain)
        print(f"Binding custom domain {domain} (zone {zone_id})...")
        client.request(
            "PUT",
            f"/accounts/{account_id}/workers/domains",
            json_body={
                "environment": "production",
                "hostname": domain,
                "service": name,
                "zone_id": zone_id,
            },
        )
        print("Custom domain bound; DNS + certificate are provisioned by "
              "Cloudflare and may take a few minutes.")
    if enable_workers_dev:
        print("Enabling workers.dev route...")
        client.request(
            "POST",
            f"/accounts/{account_id}/workers/scripts/{name}/subdomain",
            json_body={"enabled": True},
        )
        if not hostname:
            result = client.request(
                "GET", f"/accounts/{account_id}/workers/subdomain"
            ).get("result") or {}
            subdomain = result.get("subdomain")
            if subdomain:
                hostname = f"{name}.{subdomain}.workers.dev"
            else:
                print("workers.dev enabled, but the account subdomain could "
                      "not be read back; check the dashboard for the hostname.")
    if not hostname:
        print("Warning: no route bound (no --domain, no --enable-workers-dev); "
              "the Worker is uploaded but not reachable yet.")
        hostname = DOMAIN_PLACEHOLDER
    return hostname


# --------------------------------------------------------------------------
# Dry run / self-test
# --------------------------------------------------------------------------

def print_plan(
    *,
    name: str,
    domain: str | None,
    enable_workers_dev: bool,
    front_uuid: str,
    uuid_generated: bool,
    template_path: Path,
    source: str,
) -> None:
    print("DRY RUN: nothing will be uploaded; no token required.")
    print(f"  template:           {template_path}")
    print(f"  rendered script:    {len(source.encode('utf-8'))} bytes, "
          f"{UUID_PLACEHOLDER} replaced")
    print(f"  worker name:        {name}")
    print(f"  compatibility_date: {COMPATIBILITY_DATE}")
    print(f"  uuid:               {front_uuid}"
          + (" (generated; pass --uuid with this value to reuse it)"
             if uuid_generated else ""))
    print(f"  custom domain:      {domain or '(none)'}")
    print(f"  workers.dev route:  {'enable' if enable_workers_dev else '(no)'}")
    print("  would call:")
    print(f"    PUT {API_BASE}/accounts/<CF_ACCOUNT_ID>/workers/scripts/{name}")
    if domain:
        print(f"    GET {API_BASE}/zones?name=<zone of {domain}>")
        print(f"    PUT {API_BASE}/accounts/<CF_ACCOUNT_ID>/workers/domains"
              f"  (hostname={domain})")
    if enable_workers_dev:
        print(f"    POST {API_BASE}/accounts/<CF_ACCOUNT_ID>/workers/scripts/"
              f"{name}/subdomain  (enabled=true)")
    print()
    print(front_fragment(domain or DOMAIN_PLACEHOLDER, front_uuid))
    print(REMINDERS)


def run_self_test(template_path: Path) -> int:
    checks: list[str] = []

    def check(label: str, condition: bool) -> None:
        if not condition:
            raise DeployError(f"self-test FAILED: {label}")
        checks.append(label)
        print(f"  ok: {label}")

    print("self-test:")

    # UUID validation
    check("valid UUID accepted",
          is_valid_uuid("123e4567-e89b-12d3-a456-426614174000"))
    check("placeholder is not a valid UUID", not is_valid_uuid(UUID_PLACEHOLDER))
    check("garbage UUID rejected", not is_valid_uuid("not-a-uuid"))
    check("UUID normalized to canonical form",
          normalize_uuid("123E4567-E89B-12D3-A456-426614174000")
          == "123e4567-e89b-12d3-a456-426614174000")

    # Template placeholder replacement
    test_uuid = "123e4567-e89b-12d3-a456-426614174000"
    source = render_worker_source(template_path, test_uuid)
    check("template placeholder replaced",
          UUID_PLACEHOLDER not in source and test_uuid in source)
    check("template is a Cloudflare module Worker",
          "cloudflare:sockets" in source and "export default" in source)

    # Token redaction
    fake_token = "cfat_FAKEtokenForSelfTestOnly1234567890"
    leaked = f"Authorization: Bearer {fake_token} raw={fake_token}"
    cleaned = redact(leaked, fake_token)
    check("token redacted from output", fake_token not in cleaned)
    check("bearer value redacted without known token",
          "abcDEF123456" not in redact("Bearer abcDEF123456"))

    # API URL guard: plain http and foreign hosts are refused
    for bad in (
        "http://api.cloudflare.com/client/v4/zones",
        "https://evil.example.com/client/v4/zones",
        "https://api.cloudflare.com/other/zones",
    ):
        try:
            validate_api_url(bad)
        except DeployError:
            pass
        else:
            raise DeployError(f"self-test FAILED: bad API URL accepted: {bad}")
    check("http / foreign API URLs rejected", True)
    check("real API URL accepted",
          validate_api_url(f"{API_BASE}/zones").startswith("https://"))

    # Name / domain validation
    check("valid domain accepted",
          validate_domain("Front.Example.COM") == "front.example.com")
    for bad_domain in ("https://front.example.com", "front.example.com:443",
                       "localhost", "-bad.example.com"):
        try:
            validate_domain(bad_domain)
        except DeployError:
            continue
        raise DeployError(f"self-test FAILED: bad domain accepted: {bad_domain}")
    check("invalid domains rejected", True)

    # Multipart upload body carries metadata + module, never a token
    body, content_type = build_upload_body(source)
    check("multipart body has metadata and module",
          b'"main_module"' in body
          and b"application/javascript+module" in body
          and test_uuid.encode() in body
          and content_type.startswith("multipart/form-data; boundary="))

    # Dry run works with no token in the environment and prints a fragment
    saved_token = os.environ.pop("CF_API_TOKEN", None)
    try:
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            print_plan(
                name=DEFAULT_NAME,
                domain=None,
                enable_workers_dev=False,
                front_uuid=test_uuid,
                uuid_generated=False,
                template_path=template_path,
                source=source,
            )
        plan = buffer.getvalue()
    finally:
        if saved_token is not None:
            os.environ["CF_API_TOKEN"] = saved_token
    check("dry-run without token prints plan + FRONT fragment",
          "DRY RUN" in plan and "name: FRONT" in plan
          and DOMAIN_PLACEHOLDER in plan and test_uuid in plan)

    print(f"self-test: all {len(checks)} checks passed")
    return 0


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Deploy the vpngate-front Cloudflare Worker "
                    "(VLESS over WebSocket + TLS, TCP only).",
    )
    parser.add_argument("--domain",
                        help="custom domain to bind, e.g. front.example.com")
    parser.add_argument("--name", default=DEFAULT_NAME,
                        help=f"Worker script name (default: {DEFAULT_NAME})")
    parser.add_argument("--uuid",
                        help="FRONT UUID (the proxy password); generated if omitted")
    parser.add_argument("--account-id",
                        help="Cloudflare account ID (or env CF_ACCOUNT_ID)")
    parser.add_argument("--template",
                        help="path to worker-front.js template "
                             "(default: ../templates/worker-front.js)")
    parser.add_argument("--enable-workers-dev", action="store_true",
                        help="enable the <name>.<subdomain>.workers.dev route")
    parser.add_argument("--dry-run", action="store_true",
                        help="validate and print the plan + FRONT fragment; "
                             "no token needed, nothing uploaded")
    parser.add_argument("--self-test", action="store_true",
                        help="run offline self-tests and exit")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    template_path = (
        Path(args.template).expanduser() if args.template
        else default_template_path()
    )
    token = os.environ.get("CF_API_TOKEN") or None
    try:
        if args.self_test:
            return run_self_test(template_path)

        name = validate_script_name(args.name)
        domain = validate_domain(args.domain) if args.domain else None
        uuid_generated = not args.uuid
        front_uuid = (
            str(uuid.uuid4()) if uuid_generated else normalize_uuid(args.uuid)
        )
        source = render_worker_source(template_path, front_uuid)

        if args.dry_run:
            print_plan(
                name=name,
                domain=domain,
                enable_workers_dev=args.enable_workers_dev,
                front_uuid=front_uuid,
                uuid_generated=uuid_generated,
                template_path=template_path,
                source=source,
            )
            return 0

        if not token:
            raise DeployError(
                "CF_API_TOKEN is not set. Create a scoped API token in the "
                "Cloudflare dashboard and export it as CF_API_TOKEN "
                "(do not pass it as a CLI flag). Use --dry-run to validate "
                "without a token."
            )
        account_id = args.account_id or os.environ.get("CF_ACCOUNT_ID")
        if not account_id:
            raise DeployError(
                "no account ID: pass --account-id or set CF_ACCOUNT_ID"
            )
        account_id = validate_account_id(account_id.strip())

        hostname = deploy(
            name=name,
            domain=domain,
            enable_workers_dev=args.enable_workers_dev,
            source=source,
            account_id=account_id,
            token=token,
        )
        print()
        print(front_fragment(hostname, front_uuid))
        if uuid_generated:
            print("A new UUID was generated above; save it with the fragment "
                  "(redeploying without --uuid generates a different one).")
        print(REMINDERS)
        return 0
    except DeployError as exc:
        print(f"error: {redact(str(exc), token)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
