#!/usr/bin/env bash
set -u

results_dir="app/build/outputs/androidTest-results/connected"
mkdir -p "$results_dir"
adb logcat -c

gradle --no-daemon --stacktrace :app:connectedDebugAndroidTest
result=$?
if [ "$result" -ne 0 ]; then
  adb logcat -b crash -d -v threadtime | tee "$results_dir/instrumentation-crash-log.txt" || true
  adb logcat -b all -d -v threadtime > "$results_dir/instrumentation-logcat.txt" || true
  adb shell dumpsys activity activities > "$results_dir/instrumentation-activities.txt" 2>&1 || true
  adb shell dumpsys activity lastanr > "$results_dir/instrumentation-last-anr.txt" 2>&1 || true
  adb shell dumpsys package com.bobsome1.watchdawg.sensor > "$results_dir/instrumentation-package.txt" 2>&1 || true
fi

exit "$result"
