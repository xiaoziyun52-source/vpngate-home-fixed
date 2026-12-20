# vpngate-home-fixed

[中文](README.md) | [English](README.en.md) | [日本語](README.ja.md)

This project turns public VPN Gate volunteer nodes into a volunteer-node exit pool configuration: grouping, backups, and failover; the gateway forms can also re-test nodes on a schedule. Volunteers may stop hosting at any time, so nodes have no fixed expiry date — one may last a few hours, another longer. Any country can be selected; the single-country default is `US`, and multi-country / dual-pool setups are also supported (see below).

This repository is an independent implementation written from functional descriptions (the documentation, templates, and scripts are original wording). It is **not affiliated** with VPN Gate or with any existing project of a similar kind. Apart from the dated public-list snapshot examples under `examples/` (where the subscription is a placeholder), the repository contains no node data, no user subscriptions, tokens, or private credentials; templates use only placeholders and documentation-range fake IPs (`203.0.113.x`). The certificates and client keys in the examples are the public client credentials published in the VPN Gate public list, not any user's private credentials. Example snapshots go stale; regenerate before real use (see [examples/README.md](examples/README.md)).

Version 2 builds on the four forms of v1 and adds capabilities described publicly for a similar approach at its v0.8 (a fifth form, the Docker gateway; multi-country dual pools; quality tiers; a gateway watchdog; one-click install and self-check; a local console; mobile configurations; optional risk scoring and an optional fallback exit; automatic subscription refresh), while keeping the security standard unchanged or stricter. See "Differences from the original approach" below and [SECURITY.md](SECURITY.md).

## Feature highlights

- The volunteer node list is fetched over HTTPS (certificate verification, downgrade redirects refused, no plaintext fallback).
- OpenVPN configurations are rebuilt from an allowlist: only the fields required to connect are kept and dangerous directives are always removed; liveness checks use isolation flags and run with reduced privileges.
- Node classification: without reliable evidence about an IP's attributes, every node is recorded as `unknown` — nothing is invented. `public-vpn` nodes are backups by default and only fill in when the main pool falls below `--min-main`; filling in does not change their attribute label.
- Generates Mihomo (`>= 1.19.34`) configurations with the group names `前置 / 家宽优选 / 家宽备胎 / 家宽出口 / 总出口` (front / preferred pool / backup pool / volunteer exit / overall exit), DNS fake-ip plus DoH sent through the volunteer exit to avoid leaks, and the rule `MATCH,总出口`. The group names are inherited from v1 and do not indicate any verified IP attribute.
- Single-country, multi-country, and dual-pool: `--country JP` for one country; `--preset JP,KR` or `--countries JP,KR` for several, with each country in its own groups and its pinned group fail-closed — pools are never mixed across countries as a fallback.
- Quality tiers `--quality clean|balanced|fast` (default `balanced`): ordering and selection within the evidence available; when a pool is too thin, the tier rules relax selection and the output says so, while the backup fill-in rule is unchanged. A tier only affects ordering and selection; it produces no new conclusion about IP attributes.
- Generated files are written atomically with mode `0600`; if a refresh fails, the previous working configuration is kept instead of being overwritten with an empty pool.

## The five forms

| Form | What you need | Path | How it refreshes | Who it suits |
|---|---|---|---|---|
| 1. Airport merge | An "airport" subscription (a third-party proxy subscription service) | This machine → airport (front) → volunteer node (final exit) | Re-run `build_pool.py --mode airport` locally, or `refresh_subscription.sh` | Users who already have an airport subscription and want a volunteer-node exit |
| 2. Overseas gateway | A small overseas server (VPS) | Client → Shadowsocks entry (automatic + one pinned entry per country) → volunteer node | Scheduled harvester rounds + watchdog | Sharing across several devices with a stable entry address (the exit still changes) |
| 3. Direct subscription | An overseas direct-connection environment + a place to host the file | Client → volunteer node (no front) | The hosted link is refreshed on a schedule | Users overseas who want the simplest setup |
| 4. Worker front | A Cloudflare account + your own domain | This machine → VLESS+WS Worker (front) → volunteer node | Re-run `--mode worker --tcp-only` locally | Users without an airport subscription but with a domain |
| 5. Docker gateway | An overseas machine that can run Docker | Client → Shadowsocks entry inside the container → volunteer node | Scheduled harvester rounds inside the container | Users who do not want to install a stack of things on the host and prefer isolated operation |

Notes:

- Form 4 should be bound to **your own domain**; `workers.dev` may be affected by DNS pollution or be unreachable on some networks. VLESS+WS carries TCP only, so only TCP nodes are selected (`--tcp-only`).
- Pinned groups/entries are **fail-closed**: they switch only when the pinned node is judged dead, never drift just because another node is faster. In multi-country configurations (forms 1/3/4) each country has one pinned group; if a country has no usable node, that country is reported as unavailable rather than being silently served by another country's nodes. Each gateway harvester instance serves one country; a multi-country gateway runs several instances (separate directories/ports).
- Mobile use (phone/tablet clients) is covered in [MOBILE.md](MOBILE.md). It is not a sixth exit form; it connects the entries of the forms above to a mobile client.

## Quick start

Prerequisites: Python 3 and Mihomo `>= 1.19.34`. Airport mode also needs a working airport subscription.

```bash
# Single country (default US; change --country for another country)
python3 scripts/build_pool.py --country US --mode airport --out ./client.yaml

# Dual-pool example: Japan + South Korea, separate groups per country
python3 scripts/build_pool.py --preset JP,KR --mode airport --out ./client.yaml

# Quality tier (optional): clean is pickier, fast weights speed, balanced is in between
python3 scripts/build_pool.py --preset JP,KR --quality balanced \
  --mode airport --out ./client.yaml
```

Then replace `__YOUR_AIRPORT_SUBSCRIPTION_URL__` in `client.yaml` on your own machine with your airport subscription URL (keep it private; do not commit or share it), import the file into your Mihomo client, set the overall exit group (`总出口`) to the volunteer exit group (`家宽出口`), and set the front group (`前置`) to a usual airport node or its automatic group. Verify that the exit IP is in the target country and that DNS does not leak. When many nodes stop working, re-run the generation command to refresh the pool instead of editing the generated file by hand.

`client.yaml` contains your subscription URL: **keep it private and do not commit it** (`.gitignore` covers it, and generated files are mode `0600`).

Gateway / one-click install (forms 2/5; rehearse before applying):

```bash
bash scripts/install.sh --dry-run    # print the plan only; creates/modifies nothing
bash scripts/install.sh --doctor     # environment self-check (same checks as doctor.py)
bash scripts/install.sh --apply      # actually deploy (needs root): checksum verification, rollback on failure; --no-cron/--no-systemd skip timers and services
python3 scripts/doctor.py --self-test
```

Local console (optional; binds to loopback only, requires a token, read-only first):

```bash
python3 scripts/console.py --help    # check how to set the token before starting it
# open http://127.0.0.1:<port>/ in a browser and supply the local token
```

The console can also run a batch speed test (new in v2.1): it asks the local Clash/Mihomo API on the loopback interface to measure the pool nodes, with concurrency capped at 4 so volunteer nodes are not hammered. The console itself binds only to `127.0.0.1` and requires a token; the Clash API secret stays on this machine and is never rendered into the page or written to logs. A measurement is a snapshot of that moment — nodes can slow down or disappear afterwards, so treat the numbers as ordering hints, not as a promise about future performance.

Commands for the other forms, the parameter table, systemd/cron examples (examples only, never installed automatically), and troubleshooting are in [SKILL.md](SKILL.md); each sensitive action and data flow is itemised in [SECURITY.md](SECURITY.md); configuration structure examples are in `templates/`.

## Security highlights (summary)

The full text is in [SECURITY.md](SECURITY.md). These rules are fixed and must not be weakened:

- **List fetching is HTTPS-only**: certificate verification, downgrade redirects refused, no plaintext fallback; a failed fetch is an error, never a fallback.
- **OpenVPN allowlist rebuild**: remote configurations are treated as untrusted input and only connection-essential fields are kept; dangerous directives such as `script-security/up/down/plugin/management/route/redirect-gateway/client-connect/learn-address/iproute` are removed; liveness checks force `--script-security 0` + `--route-nopull` and run with reduced privileges.
- **No plaintext IP lookups**: plaintext ip-api-style endpoints are prohibited. Optional risk scoring (`--risk-scoring`) is off by default; enabling it requires your own key and an HTTPS endpoint, and the feature refuses to run without a key or over non-HTTPS. Scores are only an ordering reference and never rewrite `unknown` into a verified attribute.
- **Optional fallback is off by default**: the URnetwork fallback (`--ur-fallback-file`) is off unless configured; when traffic actually uses it, the configuration and logs state clearly that this is the fallback (a degraded state), and pinned groups never use the fallback. Its credentials live only in a local `0600` file and are never committed.
- **Secrets stay local**: subscriptions, UUIDs, passwords, and tokens go only into local generated files (`0600`) and environment variables; templates and documentation contain only placeholders and documentation-range fake IPs.
- **The console binds only to `127.0.0.1`** and requires a token, read-only first; binding to a non-loopback address is refused. Its batch speed test (v2.1) talks only to the loopback Clash/Mihomo API, with concurrency capped at 4.
- **Liveness standard**: a node counts as alive based on two signals only — it is still on the official public list, and your own test shows the expected exit IP. A local TCP connectivity check can produce false positives (for example when an intermediate network intercepts the connection) and is not evidence that a node is alive or that the exit is correct.
- **Never use it for important accounts**: banking, payments, and important account logins must not go through a volunteer-node exit; the exit operator is untrusted and the IP can change at any time.

## Differences from the original approach

Version 2 adopts the feature surface described publicly for a similar approach at its v0.8 (five forms including Docker, multi-country dual pools, quality tiers, watchdog and recovery, exit-IP verification, one-click install and doctor, local console, mobile, optional risk scoring, optional URnetwork fallback, automatic subscription refresh), but the implementation and the stated standard are independent. Key differences:

| Aspect | This version's standard |
|---|---|
| List fetching | HTTPS only with certificate verification; downgrades refused; no plaintext fallback |
| OpenVPN configurations | Allowlist rebuild; dangerous directives removed before liveness checks/generation; isolated, reduced-privilege checks |
| IP quality/risk | Not queried by default; optional scoring off by default, HTTPS-only, your own key required; no evidence means `unknown`, with no claim about IP attributes |
| Fallback exit | Off by default; degraded state stated clearly when used; pinned groups never use the fallback |
| Console | Binds only to `127.0.0.1` + token, read-only first; batch speed test via the loopback Clash API, concurrency ≤ 4 |
| Install script | `--dry-run` first, checksum verification, rollback on failure; systemd/cron are examples only, not auto-installed |
| Wording | Only verifiable facts; untested forms are labelled as such; no promise about availability, speed, or exit attributes |
| Code and text | Written independently from functional descriptions; no documentation, template, or code copied from any existing project |

## Untested areas and limitations

- **Forms not tested end to end**: the Worker front, the overseas gateway, the Docker gateway, mobile client hookups, and the console batch speed test against a live Mihomo/Clash API had not been run through completely with a real account/machine when this package was delivered (offline self-checks and structural tests are in `tests/`). On first deployment, verify domain resolution, entry connectivity, and the exit IP yourself; if verification fails, start with the troubleshooting section of [SKILL.md](SKILL.md) and the output of `scripts/doctor.py`.
- Volunteer nodes are provided by third parties on a voluntary basis and can become unreachable without warning (the volunteer stops hosting); there is no fixed expiry date. A pool can be thin, and some countries may temporarily have no nodes. Availability, speed, and exit attributes are not promised.
- Without reliable evidence, node quality is `unknown`; **no IP attribute is promised**. `public-vpn` nodes serve only as backups (including when they fill in for the main pool).
- The exit operator is untrusted: **important accounts, passwords, and payments must never** go through a volunteer-node exit.
- This project is an unofficial, independent implementation with no affiliation to VPN Gate or to any existing project of a similar kind. Apart from the `examples/` snapshot examples, the repository contains no node data; nodes come from the public list you fetch at runtime. Follow the laws where you are and the terms of each service; use at your own risk.

## Tests

`tests/` is an offline test suite: Python standard library only, no pytest assumption, no network access (every refusal case is stopped before any connection is made).

```bash
python3 tests/run_all.py            # run everything; prints PASS/FAIL/SKIP details
python3 tests/test_docs_scan.py     # or run a single test file
```

It covers OpenVPN allowlist sanitising, plaintext-list and redirect-downgrade refusal, risk-scoring refusal without a key or over non-HTTPS, multi-country rendering (per-country groups, pinned fail-closed behaviour, pinned groups never using the fallback), console host/token/Clash-API refusal, `install.sh --dry-run` creating no files, and a documentation claims scan. If a script or interface a test depends on is not ready yet, the test prints `SKIP: ...` with the reason and `run_all.py` lists it in the summary — a skip is never presented as a pass. Any failing test makes `run_all.py` exit with code 1. See [tests/README.md](tests/README.md).

## Repository layout

```text
SKILL.md        Full operations manual (choosing a form, steps for all five forms, parameters, troubleshooting)
README.md       Chinese README
README.en.md    This file (English)
README.ja.md    Japanese README
SECURITY.md     Sensitive actions, data flows, and the protection checklist
MOBILE.md       Mobile use and its limitations
CHANGELOG.md    Version history
scripts/        build_pool.py / harvest.py / deploy_worker.py /
                install.sh / doctor.py / console.py /
                build_mobile.py / refresh_subscription.sh
templates/      Configuration templates for the five forms and mobile (placeholders + fake nodes; not usable as-is)
examples/       Dated snapshot examples (they go stale; regenerate before real use)
tests/          Offline tests (python3 tests/run_all.py)
LICENSE         MIT + independent-implementation / no-affiliation notes
```
