#!/usr/bin/env bash
# One client. Keep the independent TUN firewall closed for install and removal.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
exec /usr/bin/python3 -IB "$(dirname "$0")/overlay.py" "$@"
