#!/usr/bin/env bash
set -euo pipefail
if [[ -z "${ANDROID_NDK_HOME:-}" ]]; then
  export ANDROID_NDK_HOME="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}/ndk/28.1.13356709"
fi
cargo ndk --platform 26 -t arm64-v8a -t armeabi-v7a -t x86_64 -o "$1" build --release --locked -p rustmail-core
