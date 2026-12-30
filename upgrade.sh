#!/usr/bin/env bash
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" = true && "$(adb shell getprop ro.kernel.qemu | tr -d '\r')" = 1 ]]
adb install -r "$RUNNER_TEMP/previous.apk"
adb shell am start -W -n dev.rustmail/.MainActivity |grep -E 'Status:|TotalTime:'
adb shell input keyevent KEYCODE_HOME
original=$(adb shell dumpsys package dev.rustmail | grep -m1 firstInstallTime || true)
uid=$(adb shell pm list packages -U dev.rustmail |tr -d '\r')
adb install -r RustMail-0.2.2.apk
updated=$(adb shell dumpsys package dev.rustmail | grep -m1 firstInstallTime || true)
test -n "$original" && test "$updated" = "$original"
test -n "$uid" && test "$uid" = "$(adb shell pm list packages -U dev.rustmail |tr -d '\r')"
adb shell dumpsys package dev.rustmail > "$RUNNER_TEMP/pkg"
grep 'versionName=0.2.2' "$RUNNER_TEMP/pkg"
echo "In-place install confirmed, same UID and first install time"
adb shell am start -W -n dev.rustmail/.MainActivity |grep -E 'Status:|TotalTime:'
adb shell input keyevent KEYCODE_HOME
adb shell dumpsys package com.android.chrome | grep 'versionName=' || true
adb shell am start -W -a android.intent.action.VIEW -d https://www.canva.com/login/ -p com.android.chrome |grep -E 'Status:|Activity:' || true
adb shell dumpsys activity activities |grep -E 'mResumedActivity|topResumedActivity' |head -2 || true
adb shell input keyevent KEYCODE_HOME
adb shell cmd connectivity airplane-mode enable
sleep 4
adb shell am start -W -n dev.rustmail/.MainActivity |grep -E 'Status:|TotalTime:'
adb shell input keyevent KEYCODE_HOME
adb shell cmd connectivity airplane-mode disable
echo 'Idle emulator with no linked mailbox, not a physical power measurement'
adb shell dumpsys batterystats dev.rustmail |grep -E 'CPU:|Wake lock |Estimated power use|Battery capacity:' |tail -10 || true
sleep 20
adb shell dumpsys batterystats dev.rustmail |grep -E 'CPU:|Wake lock |Estimated power use|Battery capacity:' |tail -10 || true
adb shell dumpsys activity exit-info dev.rustmail > "$RUNNER_TEMP/exit-info"
if grep -E 'reason=[0-9]+ [(](CRASH|ANR)' "$RUNNER_TEMP/exit-info"; then exit 1; fi
