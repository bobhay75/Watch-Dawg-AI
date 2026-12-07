#!/usr/bin/env bash
set -euo pipefail

results_dir="app/build/outputs/androidTest-results/connected"
mkdir -p "$results_dir"
test "$(adb shell getprop ro.build.version.sdk | tr -d '\r')" = 26
timeout 60s adb install -r -t app/build/outputs/apk/debug/app-debug.apk
timeout 60s adb install -r -t app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk

run_case() {
  local test_class=$1 test_case=$2
  local report="$results_dir/api26-$test_case${3:-}.txt"
  timeout --kill-after=10s 45s adb shell am instrument -w \
    -e class "com.bobsome1.watchdawg.sensor.${test_class}#$test_case" \
    com.bobsome1.watchdawg.sensor.test/android.test.InstrumentationTestRunner | tee "$report"
  grep -Eq '^OK \(1 test\)[[:space:]]*$' "$report"
}

run_case DeepSentinelActivityTest testStartsLockedWithSecureWindow
run_case DeepSentinelActivityTest testCredentialResultWithoutAnOutstandingPromptKeepsDashboardLocked

case "$(adb shell getprop ro.hardware | tr -d '\r')" in
  ranchu|goldfish) ;;
  *) echo 'Reboot smoke requires a disposable emulator.' >&2; exit 1 ;;
esac
run_case DeepSentinelEvidenceDeviceTest testSeedEvidenceForRebootSmoke
previous_boot=$(adb shell settings get global boot_count | tr -d '\r')
[[ "$previous_boot" =~ ^[0-9]+$ ]]
timeout 30s adb reboot
timeout 120s adb wait-for-device
deadline=$((SECONDS + 120))
until [ "$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ]; do
  if (( SECONDS >= deadline )); then
    echo 'The disposable emulator did not complete its reboot.' >&2
    exit 1
  fi
  sleep 2
done
current_boot=$(adb shell settings get global boot_count | tr -d '\r')
[[ "$current_boot" =~ ^[0-9]+$ ]]
test "$current_boot" -gt "$previous_boot"
adb shell input keyevent KEYCODE_WAKEUP
adb shell wm dismiss-keyguard
run_case DeepSentinelEvidenceDeviceTest testRecoverEvidenceAfterRebootSmoke
run_case DeepSentinelActivityTest testStartsLockedWithSecureWindow -after-reboot
