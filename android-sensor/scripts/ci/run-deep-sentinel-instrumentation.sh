#!/usr/bin/env bash
set -u

results_dir="app/build/outputs/androidTest-results/connected"
mkdir -p "$results_dir" || exit 1
fixture_dir=$(mktemp -d) || exit 1
trap 'rm -rf -- "$fixture_dir"' EXIT
fixture_aar="$fixture_dir/hev-socks5-tunnel.aar"
curl -fsSL --retry 2 --max-time 90 \
  https://github.com/heiher/hev-socks5-tunnel/releases/download/2.20.0/hev-socks5-tunnel.aar \
  -o "$fixture_aar" || exit 1
printf '%s  %s\n' ae8a2e96b80b4eccccd037805a4bb4a278090c89dbcae8bc6fcb7634e9a255b9 "$fixture_aar" \
  | sha256sum -c - || exit 1
adb logcat -c

gradle --no-daemon --stacktrace "-PnetGuardFixtureAar=$fixture_aar" \
  :netguard-fixture:installCompetitor :app:connectedDebugAndroidTest :netguard-fixture:connectedDebugAndroidTest
result=$?
if [ "$result" -ne 0 ]; then
  adb logcat -b crash -d -v threadtime | tee "$results_dir/instrumentation-crash-log.txt" || true
  adb logcat -b all -d -v threadtime > "$results_dir/instrumentation-logcat.txt" || true
  adb shell dumpsys activity activities > "$results_dir/instrumentation-activities.txt" 2>&1 || true
  adb shell dumpsys activity lastanr > "$results_dir/instrumentation-last-anr.txt" 2>&1 || true
  adb shell dumpsys package com.bobsome1.watchdawg.sensor > "$results_dir/instrumentation-package.txt" 2>&1 || true
fi

exit "$result"
