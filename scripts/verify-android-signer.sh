#!/usr/bin/env bash
# Print the Android OAuth fingerprint. Optionally enforce the one registered
# for direct installs. Play App Signing can use a different certificate.
set -euo pipefail
apk=${1:?APK path required}
expected=${2:-}
digest=$("$ANDROID_HOME/build-tools/35.0.0/apksigner" verify --print-certs "$apk" |
    awk '/^Signer #[0-9]+ certificate SHA-1 digest:/ {print toupper($NF)}')
if [[ ! "$digest" =~ ^[0-9A-F]{40}$ ]]; then
    echo "Expected exactly one Android signing certificate" >&2
    exit 1
fi
fingerprint=$(sed -E 's/(..)/\1:/g; s/:$//' <<< "$digest")
if [[ -n "$expected" ]]; then
    normalized=$(tr -d '[:space:]:' <<< "$expected" | tr '[:lower:]' '[:upper:]')
    if [[ "$digest" != "$normalized" ]]; then
        echo "APK signer $fingerprint does not match ANDROID_OAUTH_SHA1" >&2
        exit 1
    fi
fi
printf '%s\n' "$fingerprint"
