#!/usr/bin/env bash
# Disposable GitHub emulator only. No settings or input on a personal phone.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" = true && "$(adb shell getprop ro.kernel.qemu | tr -d '\r')" = 1 ]]
adb install -r app/build/outputs/apk/debug/app-debug.apk
adb install -r app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
previous=$(adb shell settings get secure autofill_service | tr -d '\r')
restore_provider() {
  if [[ "$previous" = null ]]; then
    adb shell settings delete secure autofill_service
  else
    adb shell settings put secure autofill_service "$previous"
  fi
}
trap restore_provider EXIT
adb shell settings put secure autofill_service dev.rustmail/.OtpService
sleep 1
adb shell settings get secure autofill_service
adb shell am instrument -w -e systemAutofill 1 -e class dev.rustmail.FormTest dev.rustmail.test/dev.rustmail.MailTestRunner >"$RUNNER_TEMP/form.txt" &
test_pid=$!
# Wait for the synthetic inbox change and the OS dropdown. No reads of
# keyboard text, mail, credentials, or actual data from a user device.
sleep 8
adb shell dumpsys window windows >"$RUNNER_TEMP/probe.window"
python3 - "$RUNNER_TEMP/probe.window" <<'PY'
import re, sys, subprocess
text = open(sys.argv[1]).read()
for window in re.split(r'(?m)^\s*Window #\d+ ', text)[1:]:
    title = window.splitlines()[0]
    if 'autofill' in title.lower() or 'InputProbeActivity' in title:
        bounds = re.search(r'\b(?:mFrame|frame)=\[(\d+),(\d+)\]\[(\d+),(\d+)\]',window)
        print('Test surface',title, bounds.group(0) if bounds else 'no frame')
        if 'autofill' in title.lower() and bounds:
            x,y,r,b = map(int,bounds.groups())
            if r > x and b > y:
                subprocess.run(['adb','shell','input','tap',str((x+r)//2),str((y+b)//2)],check=True)
                break
else:
    # Fallback on Android builds that omit anchored window coordinates.
    subprocess.run(['adb','shell','input','tap','125','455'],check=True)
PY
wait "$test_pid"
cat "$RUNNER_TEMP/form.txt"
adb logcat -d -s System.out:I | grep -F 'System session test:' || true
grep -F 'OK (1 test)' "$RUNNER_TEMP/form.txt"
