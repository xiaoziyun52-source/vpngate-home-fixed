#!/bin/sh
# refresh_subscription.sh - safe automatic refresh of the VPN Gate
# home-exit Mihomo config.
#
# Thin wrapper around build_pool.py in this directory. All safety
# properties are enforced there: HTTPS-only node list with
# certificate verification (no plaintext fallback), allowlist
# OpenVPN config reconstruction, atomic 0600 output replace, and
# no overwrite when there are no usable candidates. This script
# only forwards parameters, checks the exit code, and never prints
# subscription URLs, tokens, or the UR fallback URL.
#
# Typical cron use (every 30 minutes):
#   */30 * * * * /path/to/scripts/refresh_subscription.sh \
#       --preset JP,KR --mode airport --out "$HOME/vpngate-home.yaml"
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BUILD_POOL="$SCRIPT_DIR/build_pool.py"

usage() {
    cat <<'EOF'
Usage: refresh_subscription.sh [options] [-- extra build_pool.py args]

Options:
  --country CC          single country code (default: US)
  --preset JP,KR        multi-country preset (comma-separated)
  --countries JP,KR     multi-country pool (alias of --preset)
  --mode MODE           airport | direct | worker (default: airport)
  --quality QUALITY     clean | balanced | fast (default: balanced)
  --out PATH            output YAML path (default: ./vpngate-home.yaml)
  --top-n N             per-country main pool cap
  --min-main N          per-country minimum main pool size
  --tcp-only            TCP nodes only (forced in worker mode)
  --risk-scoring        enable HTTPS-only risk scoring (needs
                        VPNGATE_RISK_API_URL / VPNGATE_RISK_API_KEY env)
  --ur-fallback-file P  0600 file with your hosted fallback proxy URL
  -h, --help            show this help and exit

Anything after -- is passed through to build_pool.py unchanged.
On failure the existing output file is left untouched (build_pool.py
guarantees this) and this script exits with build_pool.py's code.
EOF
}

COUNTRY=""
PRESET=""
COUNTRIES=""
MODE="airport"
QUALITY=""
OUT="./vpngate-home.yaml"
TOP_N=""
MIN_MAIN=""
TCP_ONLY=""
RISK_SCORING=""
UR_FALLBACK_FILE=""

while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        --)
            shift
            break
            ;;
        --country|--preset|--countries|--mode|--quality|--out|--top-n|--min-main|--ur-fallback-file)
            if [ $# -lt 2 ]; then
                echo "refresh_subscription: $1 requires a value" >&2
                exit 2
            fi
            case "$1" in
                --country) COUNTRY=$2 ;;
                --preset) PRESET=$2 ;;
                --countries) COUNTRIES=$2 ;;
                --mode) MODE=$2 ;;
                --quality) QUALITY=$2 ;;
                --out) OUT=$2 ;;
                --top-n) TOP_N=$2 ;;
                --min-main) MIN_MAIN=$2 ;;
                --ur-fallback-file) UR_FALLBACK_FILE=$2 ;;
            esac
            shift 2
            ;;
        --tcp-only)
            TCP_ONLY=1
            shift
            ;;
        --risk-scoring)
            RISK_SCORING=1
            shift
            ;;
        *)
            echo "refresh_subscription: unknown argument: $1 (see --help)" >&2
            exit 2
            ;;
    esac
done
# Remaining "$@" are extra build_pool.py args.

if [ -n "$COUNTRY" ] && { [ -n "$PRESET" ] || [ -n "$COUNTRIES" ]; }; then
    echo "refresh_subscription: pass either --country or --preset/--countries, not both" >&2
    exit 2
fi
case "$MODE" in
    airport|direct|worker) ;;
    *)
        echo "refresh_subscription: --mode must be airport, direct or worker" >&2
        exit 2
        ;;
esac
if [ ! -f "$BUILD_POOL" ]; then
    echo "refresh_subscription: build_pool.py not found next to this script" >&2
    exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
    echo "refresh_subscription: python3 not found in PATH" >&2
    exit 1
fi

# Build the argument list without eval and without echoing values
# (values may include file paths; nothing here is printed anyway).
set -- "$@" --mode "$MODE" --out "$OUT"
if [ -n "$COUNTRY" ]; then
    set -- "$@" --country "$COUNTRY"
fi
if [ -n "$PRESET" ]; then
    set -- "$@" --preset "$PRESET"
fi
if [ -n "$COUNTRIES" ]; then
    set -- "$@" --countries "$COUNTRIES"
fi
if [ -n "$QUALITY" ]; then
    set -- "$@" --quality "$QUALITY"
fi
if [ -n "$TOP_N" ]; then
    set -- "$@" --top-n "$TOP_N"
fi
if [ -n "$MIN_MAIN" ]; then
    set -- "$@" --min-main "$MIN_MAIN"
fi
if [ -n "$TCP_ONLY" ]; then
    set -- "$@" --tcp-only
fi
if [ -n "$RISK_SCORING" ]; then
    set -- "$@" --risk-scoring
fi
if [ -n "$UR_FALLBACK_FILE" ]; then
    set -- "$@" --ur-fallback-file "$UR_FALLBACK_FILE"
fi

# build_pool.py fetches over HTTPS only, writes atomically (0600),
# and refuses to overwrite the output when no candidates are usable.
set +e
python3 "$BUILD_POOL" "$@"
RC=$?
set -e
if [ "$RC" -ne 0 ]; then
    echo "refresh_subscription: refresh failed (exit $RC); existing output left untouched" >&2
    exit "$RC"
fi
