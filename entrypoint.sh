#!/usr/bin/env bash
set -euo pipefail

# Export PATH for Go binaries
export PATH="${PATH}:/root/go/bin:/usr/local/go/bin"

# Export environment variables for tool configuration
export SUBFASTER_PROVIDER_CONFIG="${SUBFASTER_PROVIDER_CONFIG:-}"
export ASN_CONFIG_FILE="${ASN_CONFIG_FILE:-}"
export WAYMORE_MODE="${WAYMORE_MODE:-U}"

# Ensure output directory exists and is writable. Files created with umask 022
# are world-readable for the host user; do NOT recursively chmod the host bind
# mount (that mutates pre-existing host files and broadens their permissions).
umask 022
if [[ ! -d "/output" ]]; then
    mkdir -p /output
fi

# Execute the recon script with all passed arguments
exec /opt/scripts/recon.sh "$@"
