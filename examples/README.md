# Examples

## us-airport-merge.yaml

Generated 2026-12-11 from the public VPN Gate list: US volunteer nodes in
airport-merge mode (your proxy subscription as the front hop, VPN Gate nodes
as the final exit).

- Snapshot example only. Volunteer nodes can become unreachable at any time
  when a volunteer stops hosting; there is no fixed expiry date (hours or
  longer). Regenerate before real use:
  `python3 scripts/build_pool.py --country US --mode airport --out vpngate-merge.yaml`
- The subscription URL is only the placeholder
  `__YOUR_AIRPORT_SUBSCRIPTION_URL__`. Replace it locally; never commit a
  filled-in config.
- The certificates/client keys inside are the public client credentials that
  VPN Gate publishes for these volunteer nodes (shared public account), not
  any user's private credentials. They are included so the example imports
  as-is.
