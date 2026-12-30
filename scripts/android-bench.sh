#!/usr/bin/env bash
set -euo pipefail

package="${1:?Supply the Android package name}"
activity="${2:?Supply the launch component, such as dev.rustmail/.MainActivity}"
samples="${3:-20}"
adb wait-for-device
printf 'package,trial,total_time_ms,wait_time_ms\n'
for ((trial=1; trial<=samples; trial++)); do
  values="$(adb shell am start -W -S -n "$activity" | tr -d '\r')"
  if [[ "$values" != *"Status: ok"* ]]; then
    printf '%s\n' "$values" >&2
    exit 1
  fi
  total="$(awk '$1 == "TotalTime:" {print $2}' <<< "$values")"
  wait_time="$(awk '$1 == "WaitTime:" {print $2}' <<< "$values")"
  printf '%s,%d,%s,%s\n' "$package" "$trial" "$total" "$wait_time"
done
adb shell dumpsys meminfo "$package" >&2
