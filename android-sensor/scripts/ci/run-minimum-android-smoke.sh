#!/usr/bin/env bash
set -euo pipefail

results_dir="app/build/outputs/androidTest-results/connected"
mkdir -p "$results_dir"
test "$(adb shell getprop ro.build.version.sdk | tr -d '\r')" = 26
timeout 60s adb install -r -t app/build/outputs/apk/debug/app-debug.apk
timeout 60s adb install -r -t app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk

for test_case in testStartsLockedWithSecureWindow \
    testCredentialResultWithoutAnOutstandingPromptKeepsDashboardLocked; do
  report="$results_dir/api26-$test_case.txt"
  timeout --kill-after=10s 45s adb shell am instrument -w \
    -e class "com.bobsome1.watchdawg.sensor.DeepSentinelActivityTest#$test_case" \
    com.bobsome1.watchdawg.sensor.test/android.test.InstrumentationTestRunner | tee "$report"
  grep -Eq '^OK \(1 test\)[[:space:]]*$' "$report"
done
