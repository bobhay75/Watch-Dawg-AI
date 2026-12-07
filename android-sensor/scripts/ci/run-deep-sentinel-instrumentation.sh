#!/usr/bin/env bash
set -u

results_dir="app/build/outputs/androidTest-results/connected"
mkdir -p "$results_dir" || exit 1
fixture_dir=$(mktemp -d) || exit 1
observer_pid=
previous_stay_on=
owner_tcp_reverse=
cleanup() {
  if [ -n "$owner_tcp_reverse" ]; then
    adb reverse --remove tcp:51887 >/dev/null 2>&1 || true
  fi
  if [ -n "$observer_pid" ]; then
    kill "$observer_pid" 2>/dev/null || true
    wait "$observer_pid" 2>/dev/null || true
  fi
  if [ "$previous_stay_on" = null ]; then
    adb shell settings delete global stay_on_while_plugged_in >/dev/null
  elif [ -n "$previous_stay_on" ]; then
    adb shell settings put global stay_on_while_plugged_in "$previous_stay_on"
  fi
  rm -rf -- "$fixture_dir"
}
trap cleanup EXIT
fixture_aar="$fixture_dir/hev-socks5-tunnel.aar"
if [ "$#" -eq 1 ]; then
  cp -- "$1" "$fixture_aar" || exit 1
  sha256sum "$fixture_aar" > "$results_dir/netguard-source-fixture-sha256.txt" || exit 1
elif [ "$#" -eq 0 ]; then
  curl -fsSL --retry 2 --max-time 90 \
    https://github.com/heiher/hev-socks5-tunnel/releases/download/2.20.0/hev-socks5-tunnel.aar \
    -o "$fixture_aar" || exit 1
  printf '%s  %s\n' ae8a2e96b80b4eccccd037805a4bb4a278090c89dbcae8bc6fcb7634e9a255b9 "$fixture_aar" \
    | sha256sum -c - || exit 1
else
  echo "Usage: $0 [source-built fixture AAR]" >&2
  exit 2
fi
if [ "$(cat /proc/sys/net/ipv4/ip_unprivileged_port_start)" -le 53 ]; then
  python3 scripts/ci/netguard-egress-observer.py "$fixture_dir" &
else
  sudo -n setpriv --reuid "$(id -u)" --regid "$(id -g)" --clear-groups \
    --inh-caps=-all,+net_bind_service --ambient-caps=-all,+net_bind_service \
    --bounding-set=-all,+net_bind_service \
    python3 scripts/ci/netguard-egress-observer.py "$fixture_dir" &
fi
observer_pid=$!
for attempt in {1..50}; do
  [ -f "$fixture_dir/ready" ] && break
  kill -0 "$observer_pid" 2>/dev/null || exit 1
  sleep 0.1
done
[ -f "$fixture_dir/ready" ] || exit 1
case "$(adb shell getprop ro.hardware | tr -d '\r')" in
  ranchu|goldfish) ;;
  *) echo "The instrumentation runner requires a disposable Android emulator." >&2; exit 1 ;;
esac
previous_stay_on=$(adb shell settings get global stay_on_while_plugged_in | tr -d '\r')
adb shell svc power stayon true &&
  adb shell input keyevent KEYCODE_WAKEUP &&
  adb shell wm dismiss-keyguard || exit 1
adb logcat -c

dashboard_test=com.bobsome1.watchdawg.sensor.DeepSentinelActivityTest
timeout --kill-after=20s 8m gradle --no-daemon --stacktrace --continue "-PnetGuardFixtureAar=$fixture_aar" \
  -PdeepSentinelExcludeCredentialFixture \
  :netguard-fixture:lintDebug :netguard-fixture:installCompetitor :netguard-fixture:assembleManagedVpn \
  :app:connectedDebugAndroidTest :netguard-fixture:connectedDebugAndroidTest
result=$?
if [ "$#" -eq 1 ]; then
  if adb reverse tcp:51887 tcp:51887 >/dev/null; then
    owner_tcp_reverse=1
  else
    exit 1
  fi
  if ! timeout --kill-after=20s 5m gradle --no-daemon --stacktrace \
      "-PnetGuardOwnerTcpAar=$fixture_aar" -PdeepSentinelTestOwnerTcpPreview \
      "-Pandroid.testInstrumentationRunnerArguments.class=$dashboard_test#testIsolatedOwnerTcpConsentAndFixedExchange,$dashboard_test#testIsolatedOwnerTcpManualRevocation,$dashboard_test#testIsolatedOwnerTcpExpiresWithReplyPending" \
      :app:connectedOwnerTcpPreviewAndroidTest; then
    result=1
  fi
  owner_tcp_accepts=$(cat "$fixture_dir/owner-tcp-host-accepts" 2>/dev/null)
  owner_tcp_close_ms=$(cat "$fixture_dir/owner-tcp-host-close-ms" 2>/dev/null)
  {
    printf 'accepted-streams %s\n' "${owner_tcp_accepts:-0}"
    for phase in forwarded closed; do
      observed=no
      [ ! -f "$fixture_dir/owner-tcp-host-$phase" ] || observed=yes
      printf '%s %s\n' "$phase" "$observed"
    done
    printf 'close-ms %s\n' "${owner_tcp_close_ms:-unobserved}"
  } > "$results_dir/netguard-owner-tcp-observations.txt"
  if [ "$owner_tcp_accepts" != 1 ] || [ ! -f "$fixture_dir/owner-tcp-host-forwarded" ] ||
      [ ! -f "$fixture_dir/owner-tcp-host-closed" ]; then
    echo "The owner TCP host observer did not verify exactly one accepted stream with a fixed request and EOF." >&2
    result=1
  else
    printf 'Observed owner TCP request and end-of-stream after %s ms.\n' \
      "$owner_tcp_close_ms" | tee "$results_dir/netguard-owner-tcp-host.txt"
  fi
  owner_revoke_ms=$(cat "$fixture_dir/owner-tcp-revoke-host-close-ms" 2>/dev/null)
  owner_revoke_accepts=$(cat "$fixture_dir/owner-tcp-revoke-host-accepts" 2>/dev/null)
  printf 'accepted-streams %s\nclose-ms %s\n' "${owner_revoke_accepts:-0}" "${owner_revoke_ms:-unobserved}" \
    > "$results_dir/netguard-owner-tcp-revoke-observations.txt"
  if [ "$owner_revoke_accepts" != 1 ] || [ ! -f "$fixture_dir/owner-tcp-revoke-host-forwarded" ] ||
     [ ! -f "$fixture_dir/owner-tcp-revoke-host-closed" ] ||
     [[ ! "$owner_revoke_ms" =~ ^[0-9]{1,5}$ ]] || [ "$owner_revoke_ms" -ge 750 ]; then
    echo "The owner TCP observer did not verify stream closure within 750 ms of the held request." >&2
    result=1
  fi
  owner_expiry_ms=$(cat "$fixture_dir/owner-tcp-expiry-host-close-ms" 2>/dev/null)
  owner_expiry_accepts=$(cat "$fixture_dir/owner-tcp-expiry-host-accepts" 2>/dev/null)
  printf 'accepted-streams %s\nclose-ms %s\n' "${owner_expiry_accepts:-0}" "${owner_expiry_ms:-unobserved}" \
    > "$results_dir/netguard-owner-tcp-expiry-observations.txt"
  if [ "$owner_expiry_accepts" != 1 ] || [ ! -f "$fixture_dir/owner-tcp-expiry-host-forwarded" ] ||
     [ ! -f "$fixture_dir/owner-tcp-expiry-host-closed" ] ||
     [[ ! "$owner_expiry_ms" =~ ^[0-9]{1,5}$ ]] || [ "$owner_expiry_ms" -ge 3500 ]; then
    echo "The owner TCP observer did not verify automatic expiry of the held request." >&2
    result=1
  fi
fi
for phase in forwarded restart-forwarded binary-udp dns-ipv4 leased leased-peer survivor tcp-host-forwarded tcp-host-closed; do
  observed=no
  [ ! -f "$fixture_dir/$phase" ] || observed=yes
  printf '%s %s\n' "$phase" "$observed"
done > "$results_dir/netguard-host-observations.txt"
tcp_close_ms=$(cat "$fixture_dir/tcp-host-close-ms" 2>/dev/null)
# The fixture can close an idle socket after five seconds. Require earlier host-observed EOF.
if [ ! -f "$fixture_dir/tcp-host-forwarded" ] || [ ! -f "$fixture_dir/tcp-host-closed" ] ||
   [[ ! "$tcp_close_ms" =~ ^[0-9]{1,5}$ ]] || [ "$tcp_close_ms" -ge 3500 ]; then
  echo "The TCP host observer did not verify the bound exchange and early stream closure." >&2
  result=1
else
  printf 'Observed the fixed IPv4 TCP request and end-of-stream after %s ms on the emulator host.\n' "$tcp_close_ms" \
    | tee "$results_dir/netguard-tcp-host.txt"
fi
if [ "$result" -eq 124 ] || [ "$result" -eq 137 ]; then
  echo "Android instrumentation exceeded its time limit. Collecting emulator diagnostics." >&2
fi
if [ -f "$fixture_dir/active" ]; then
  echo "The host received protected fixture traffic" >&2
  result=1
fi
if [ -f "$fixture_dir/wifi-lost" ] || [ -f "$fixture_dir/wifi-restored" ]; then
  echo "The host received a protected fixture probe during Wi-Fi loss or restoration" >&2
  result=1
fi
if [ -f "$fixture_dir/revoked" ]; then
  echo "The host received a probe after the relay was revoked" >&2
  result=1
fi
if [ -f "$fixture_dir/expired" ] || [ -f "$fixture_dir/expired-peer" ]; then
  echo "The host received a probe after the relay lease expired" >&2
  result=1
fi
if [ -f "$fixture_dir/screen-off" ] || [ -f "$fixture_dir/screen-off-peer" ]; then
  echo "The host received a probe after screen-off revoked the relay leases" >&2
  result=1
fi
if [ -f "$fixture_dir/policy-rejected" ] || [ -f "$fixture_dir/policy-recovered-no-lease" ]; then
  echo "A relay probe escaped during signed policy rejection or recovery." >&2
  result=1
fi
if [ -f "$fixture_dir/upstream-revoked" ] || [ -f "$fixture_dir/upstream-revoked-peer" ] ||
   [ -f "$fixture_dir/upstream-arrival-revoked" ]; then
  echo "The host received a probe after upstream-loss revocation" >&2
  result=1
fi
if [ "$result" -eq 0 ] && { [ ! -f "$fixture_dir/forwarded" ] || [ ! -f "$fixture_dir/leased" ] ||
  [ ! -f "$fixture_dir/restart-forwarded" ]; }; then
  echo "The host did not receive every required authorized relay probe" >&2
  result=1
fi
if [ "$result" -eq 0 ] && [ ! -f "$fixture_dir/binary-udp" ]; then
  echo "The independent host did not receive the binary UDP fixture." >&2
  result=1
fi
if [ "$result" -eq 0 ] && [ ! -f "$fixture_dir/dns-ipv4" ]; then
  echo "The independent host did not observe the approved IPv4 DNS query." >&2
  result=1
fi
if [ -f "$fixture_dir/dns-ipv4-before-lease" ] || [ -f "$fixture_dir/dns-ipv4-after-lease" ]; then
  echo "The independent host received a DNS query outside its lease." >&2
  result=1
fi
if [ "$result" -eq 0 ] && { [ ! -s "$fixture_dir/leased-peer" ] || cmp -s "$fixture_dir/leased" "$fixture_dir/leased-peer"; }; then
  echo "The host did not observe both leased relay flows on separate sockets" >&2
  result=1
fi
if [ -f "$fixture_dir/flow-revoked" ]; then
  echo "The host received a packet on the selectively revoked flow" >&2
  result=1
fi
if [ "$result" -eq 0 ] && ! cmp -s "$fixture_dir/leased" "$fixture_dir/survivor"; then
  echo "The remaining flow did not stay on its original protected socket" >&2
  result=1
fi
if [ "$result" -eq 0 ] && { [ ! -f "$fixture_dir/before" ] || [ ! -f "$fixture_dir/after" ]; }; then
  echo "The host did not observe both direct-path controls" >&2
  result=1
fi
if [ "$result" -eq 0 ]; then
  echo "The host observed direct controls before and after the VPN and no protected probe."
  echo "The host observed the authorized relay probe and no probe after revocation."
  echo "The host observed both leased relay flows on separate sockets and no probe after expiry."
  echo "Selective revocation left the other flow on its original socket."
  echo "The host observed no probe after screen-off revocation."
fi
if [ "$result" -eq 0 ]; then
  if timeout 60s adb install -r -t app/build/outputs/apk/debug/app-debug.apk &&
     timeout 60s adb install -r -t app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk; then
    evidence_test=com.bobsome1.watchdawg.sensor.DeepSentinelEvidenceDeviceTest
    evidence_result="$results_dir/blackbox-export-fixture.txt"
    timeout --kill-after=10s 90s adb shell am instrument -w \
      -e class "$evidence_test#testEncryptedRecordRetentionAndSignedExport" \
      com.bobsome1.watchdawg.sensor.test/android.test.InstrumentationTestRunner | tee "$evidence_result"
    evidence_status=${PIPESTATUS[0]}
    if [ "$evidence_status" -ne 0 ] || ! grep -Eq '^OK \(1 test\)[[:space:]]*$' "$evidence_result"; then
      result=1
    fi
  else
    result=1
  fi
fi
if [ "$result" -eq 0 ]; then
  for evidence in ci-blackbox-first.json ci-blackbox-retained.json ci-blackbox-containment.json ci-blackbox-key-id; do
    if ! timeout 15s adb exec-out run-as com.bobsome1.watchdawg.sensor cat "cache/$evidence" > "$fixture_dir/$evidence"; then
      echo "Could not read the synthetic Android BlackBox export fixture." >&2
      result=1
      break
    fi
  done
  if ! timeout 15s adb shell run-as com.bobsome1.watchdawg.sensor rm -f \
    cache/ci-blackbox-first.json cache/ci-blackbox-retained.json cache/ci-blackbox-containment.json cache/ci-blackbox-key-id; then
    result=1
  fi
fi
if [ "$result" -eq 0 ]; then
  node --input-type=module - "$fixture_dir" <<'JS' > "$results_dir/blackbox-offline-verification.txt"
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { verifyPostureExport } from "../deep-sentinel/verify-evidence.mjs";

const read = (name) => readFileSync(join(process.argv[2], `ci-blackbox-${name}`), "utf8");
const key = read("key-id");
const first = read("first.json");
const last = read("retained.json");
const checkpoint = verifyPostureExport(first, key);
assert.equal(checkpoint.lastSequence, 1);
const verified = verifyPostureExport(last, key, { sequence: checkpoint.lastSequence, hash: checkpoint.lastHash });
assert.equal(verified.firstSequence, 2);
assert.equal(verified.lastSequence, 3);
assert.throws(() => verifyPostureExport(first, key, { sequence: checkpoint.lastSequence, hash: checkpoint.lastHash }),
  /does not extend the checkpoint/);
const containment = read("containment.json");
const mixed = verifyPostureExport(containment, key, { sequence: verified.lastSequence, hash: verified.lastHash });
assert.equal(mixed.firstSequence, 4);
assert.equal(mixed.lastSequence, 5);
const payload = JSON.parse(Buffer.from(JSON.parse(containment).signed_payload, "base64").toString("utf8"));
assert.equal(payload.format, "watchdawg.deep-sentinel.posture.v2");
assert.equal(Object.hasOwn(payload.records[0], "managed_containment"), false);
assert.equal(payload.records[1].managed_containment, "suspended");
console.log("Verified Android-signed posture and containment exports against their checkpoints and rejected replay.");
JS
  if [ "$?" -ne 0 ]; then
    echo "The offline verifier could not authenticate Android's BlackBox exports." >&2
    result=1
  fi
fi
if [ "$result" -eq 0 ]; then
  credential_result="$results_dir/credential-instrumentation.txt"
  if timeout 60s adb install -r -t netguard-fixture/build/outputs/apk/debug/netguard-fixture-debug.apk &&
     timeout 60s adb install -r -t app/build/outputs/apk/debug/app-debug.apk &&
     timeout 60s adb install -r -t app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk; then
    timeout --kill-after=10s 155s adb shell am instrument -w -e class "$dashboard_test#testDashboardLockRequiresFreshDeviceCredential" \
      com.bobsome1.watchdawg.sensor.test/android.test.InstrumentationTestRunner | tee "$credential_result"
    credential_status=${PIPESTATUS[0]}
    if [ "$credential_status" -ne 0 ] || ! grep -Eq '^OK \(1 test\)[[:space:]]*$' "$credential_result"; then
      echo "The required device credential fixture did not pass." >&2
      result=1
    fi
    if [ ! -f "$fixture_dir/owner-vpn-udp" ] || [ ! -f "$fixture_dir/owner-vpn-recovered" ] ||
       [ ! -f "$fixture_dir/owner-vpn-dashboard-probe" ] ||
       [ ! -f "$fixture_dir/owner-vpn-parallel-udp" ] ||
       [ -f "$fixture_dir/owner-vpn-dashboard-denied-leak" ] ||
       [ -f "$fixture_dir/owner-vpn-capacity-leak" ] ||
       [ -f "$fixture_dir/owner-vpn-deadbolt" ] || [ -f "$fixture_dir/owner-vpn-upstream-lost" ] ||
       [ -f "$fixture_dir/owner-vpn-upstream-restored" ]; then
      echo "The host did not observe the expected owner VPN, Deadbolt, and upstream behavior." >&2
      result=1
    else
      printf 'Owner VPN UDP observed from the dashboard, on two parallel flows, before Deadbolt and after recovery. No UDP past the worker cap, on the denied dashboard test port, or after Deadbolt, Wi-Fi loss, or Wi-Fi replacement.\n' \
        > "$results_dir/netguard-owner-host.txt"
    fi
    if [ ! -f "$fixture_dir/owner-dns-approved" ] || [ ! -f "$fixture_dir/owner-dns-mismatched" ] ||
       [ -f "$fixture_dir/owner-dns-denied" ]; then
      echo "The host did not observe the expected owner VPN DNS behavior." >&2
      for marker in owner-dns-approved owner-dns-mismatched owner-dns-denied; do
        observation=absent
        if [ -f "$fixture_dir/$marker" ]; then observation=observed; fi
        printf '%s: %s\n' "$marker" "$observation" |
          tee -a "$results_dir/netguard-owner-host.txt" >&2
      done
      result=1
    else
      printf 'Approved and mismatched-reply DNS fixtures reached the host. Denied-name DNS absent.\n' \
        >> "$results_dir/netguard-owner-host.txt"
    fi
    if [ ! -f "$fixture_dir/owner-vpn-leased-probe" ] || [ ! -f "$fixture_dir/owner-vpn-lease-cancellation" ] ||
       [ ! -f "$fixture_dir/owner-vpn-lease-expiry" ] ||
       [ ! -f "$fixture_dir/owner-vpn-lease-late-reply" ] || [ -f "$fixture_dir/owner-vpn-before-lease" ] ||
       [ -f "$fixture_dir/owner-vpn-after-lease" ]; then
      echo "The host did not observe the expected socket-specific VPN lease behavior." >&2
      for marker in owner-vpn-leased-probe owner-vpn-lease-cancellation owner-vpn-lease-expiry \
        owner-vpn-lease-late-reply owner-vpn-before-lease owner-vpn-after-lease; do
        observation=absent
        if [ -f "$fixture_dir/$marker" ]; then observation=observed; fi
        printf '%s: %s\n' "$marker" "$observation" |
          tee -a "$results_dir/netguard-owner-host.txt" >&2
      done
      result=1
    else
      printf 'The host observed the owner-authorized UDP probe and the expiry trial, sent the late echo, and observed neither unleased attempt.\n' \
        >> "$results_dir/netguard-owner-host.txt"
    fi
    if ! timeout 30s adb shell pm revoke --user 0 com.bobsome1.watchdawg.sensor android.permission.READ_PHONE_STATE; then
      echo "Could not revoke the disposable SIM review grant." >&2
      result=1
    fi
  else
    result=1
  fi
fi
if [ "$result" -eq 0 ]; then
  emulator_hardware=$(adb shell getprop ro.hardware | tr -d '\r')
  if [ "$emulator_hardware" != ranchu ] && [ "$emulator_hardware" != goldfish ]; then
    echo "Deadbolt restart testing requires the disposable emulator." >&2
    result=1
  fi
fi
if [ "$result" -eq 0 ]; then
  for phase in testStageDeadboltForRestart testRecoverDeadboltAfterRestart; do
    deadbolt_result="$results_dir/$phase.txt"
    if ! timeout 30s adb shell am force-stop com.bobsome1.watchdawg.sensor; then
      result=1
      break
    fi
    timeout --kill-after=10s 155s adb shell am instrument -w -e class "$dashboard_test#$phase" \
      com.bobsome1.watchdawg.sensor.test/android.test.InstrumentationTestRunner | tee "$deadbolt_result"
    deadbolt_status=${PIPESTATUS[0]}
    if [ "$deadbolt_status" -ne 0 ] || ! grep -Eq '^OK \(1 test\)[[:space:]]*$' "$deadbolt_result"; then
      echo "Deadbolt restart fixture failed during $phase." >&2
      result=1
      break
    fi
  done
  if [ "$result" -ne 0 ]; then
    # The two restart phases share this disposable emulator PIN.
    timeout 30s adb shell locksettings clear --old 1937 >/dev/null 2>&1 || true
  fi
fi
if [ "$result" -eq 0 ]; then
  managed_result="$results_dir/managed-instrumentation.txt"
  managed_admin=com.bobsome1.watchdawg.netguardfixture/.FixtureDeviceAdminReceiver
  managed_target=com.bobsome1.watchdawg.netguardfixture.test/android.test.InstrumentationTestRunner
  managed_permission_peer=com.bobsome1.watchdawg.netguardfixture.competitor
  emulator_hardware=$(adb shell getprop ro.hardware | tr -d '\r')
  if [ "$emulator_hardware" != ranchu ] && [ "$emulator_hardware" != goldfish ]; then
    echo "Managed policy testing requires the disposable emulator." >&2
    result=1
  elif timeout 60s adb install -r -t netguard-fixture/build/outputs/apk/managedVpn/netguard-fixture-managedVpn.apk &&
       timeout 60s adb install -r -t netguard-fixture/build/outputs/apk/competitor/netguard-fixture-competitor.apk &&
       timeout 60s adb install -r -t netguard-fixture/build/outputs/apk/debug/netguard-fixture-debug.apk &&
       timeout 60s adb install -r -t netguard-fixture/build/outputs/apk/androidTest/debug/netguard-fixture-debug-androidTest.apk &&
       timeout 30s adb shell pm grant --user 0 com.bobsome1.watchdawg.netguardfixture android.permission.CAMERA &&
       timeout 30s adb shell pm grant --user 0 "$managed_permission_peer" android.permission.RECORD_AUDIO &&
       timeout 30s adb shell dpm set-device-owner --user 0 "$managed_admin"; then
    timeout --kill-after=10s 90s adb shell am instrument -w \
      -e class com.bobsome1.watchdawg.netguardfixture.ManagedPolicyFixtureTest "$managed_target" \
      | tee "$managed_result"
    managed_status=${PIPESTATUS[0]}
    if [ "$managed_status" -ne 0 ] || ! grep -Eq '^OK \(4 tests\)[[:space:]]*$' "$managed_result"; then
      echo "The required managed policy fixture did not pass." >&2
      result=1
    fi
    tcp_read_result="$results_dir/tcp-proxy-and-revocation.txt"
    tcp_fixture_class=com.bobsome1.watchdawg.netguardfixture.NetGuardTunnelDeviceTest
    tcp_read_cases="$tcp_fixture_class#testTcpRevocationRejectsAnIncompleteReply"
    tcp_read_cases+=",$tcp_fixture_class#testTcpProxyRejectsIncorrectSessionCredential"
    tcp_read_cases+=",$tcp_fixture_class#testTcpReadRejectsQueuedBytesAtDeadline"
    timeout --kill-after=10s 60s adb shell am instrument -w \
      -e class "$tcp_read_cases" \
      "$managed_target" | tee "$tcp_read_result"
    tcp_read_status=${PIPESTATUS[0]}
    if [ "$tcp_read_status" -ne 0 ] || ! grep -Eq '^OK \(3 tests\)[[:space:]]*$' "$tcp_read_result"; then
      echo "The TCP authentication, revocation, and read deadline fixtures did not pass." >&2
      result=1
    fi
    if ! timeout 30s adb shell pm revoke --user 0 "$managed_permission_peer" android.permission.RECORD_AUDIO; then
      echo "Android did not clear the test microphone permission." >&2
      result=1
    fi
    if [ -f "$fixture_dir/managed-active" ] || [ ! -f "$fixture_dir/managed-before" ] ||
       [ ! -f "$fixture_dir/managed-after" ]; then
      echo "Managed lockdown requires both direct controls and no protected host probe." >&2
      result=1
    fi
    if ! timeout 30s adb shell dpm remove-active-admin --user 0 "$managed_admin" ||
       ! owners=$(timeout 20s adb shell dpm list-owners) ||
       grep -Fq com.bobsome1.watchdawg.netguardfixture <<< "$owners"; then
      echo "Android did not remove the test device owner." >&2
      result=1
    fi
  else
    result=1
  fi
fi
if [ "$result" -eq 0 ]; then
  preview_result="$results_dir/managed-preview-instrumentation.txt"
  preview_package=com.bobsome1.watchdawg.sensor.managed
  preview_admin="$preview_package/com.bobsome1.watchdawg.sensor.DeepSentinelAdminReceiver"
  telecom_peer=com.bobsome1.watchdawg.netguardfixture.telecompeer
  if timeout --kill-after=20s 6m gradle --no-daemon --stacktrace -PdeepSentinelTestManagedPreview "-PnetGuardFixtureAar=$fixture_aar" \
       :app:assembleManagedPreview :app:assembleManagedPreviewAndroidTest :netguard-fixture:assembleTelecomPeer &&
     timeout 60s adb install -r -t app/build/outputs/apk/managedPreview/app-managedPreview.apk &&
     timeout 60s adb install -r -t app/build/outputs/apk/androidTest/managedPreview/app-managedPreview-androidTest.apk &&
     timeout 60s adb install -r -t netguard-fixture/build/outputs/apk/telecomPeer/netguard-fixture-telecomPeer.apk &&
     timeout 30s adb shell pm grant --user 0 "$telecom_peer" android.permission.RECORD_AUDIO &&
     timeout 30s adb shell pm grant --user 0 "$managed_permission_peer" android.permission.RECORD_AUDIO &&
     timeout 30s adb shell dpm set-device-owner --user 0 "$preview_admin"; then
    timeout --kill-after=10s 90s adb shell am instrument -w \
      -e class "$dashboard_test#testManagedPreviewPoliciesRequireCredentialAndRoundTrip" \
      "$preview_package.test/android.test.InstrumentationTestRunner" | tee "$preview_result"
    preview_status=${PIPESTATUS[0]}
    if [ "$preview_status" -ne 0 ] || ! grep -Eq '^OK \(1 test\)[[:space:]]*$' "$preview_result"; then
      echo "The enrolled Watch-Dawg Managed preview fixture did not pass." >&2
      result=1
    fi
    if ! timeout 30s adb uninstall "$telecom_peer" ||
       ! timeout 30s adb shell pm revoke --user 0 "$managed_permission_peer" android.permission.RECORD_AUDIO; then
      echo "Android did not clear the Managed preview test microphone permission." >&2
      result=1
    fi
    if ! timeout 30s adb shell dpm remove-active-admin --user 0 "$preview_admin" ||
       ! owners=$(timeout 20s adb shell dpm list-owners) ||
       grep -Fq "$preview_package" <<< "$owners"; then
      echo "Android did not remove the Watch-Dawg preview test device owner." >&2
      result=1
    fi
  else
    result=1
  fi
fi
if [ "$result" -eq 0 ]; then
  isolated_preview=com.bobsome1.watchdawg.sensor.vpnpreview
  consumer_package=com.bobsome1.watchdawg.sensor
  isolated_result="$results_dir/isolated-vpn-preview.txt"
  if timeout 20s adb shell pm path --user 0 "$isolated_preview" | grep -q '^package:'; then
    echo "Use an emulator without an existing isolated VPN preview." >&2
    result=1
  elif consumer_before=$(timeout 20s adb shell pm path --user 0 "$consumer_package") &&
       timeout 60s adb install -t app/build/outputs/apk/vpnPreview/app-vpnPreview.apk; then
    if ! timeout 30s adb shell am start -W -n "$isolated_preview/$consumer_package.MainActivity" \
          > "$isolated_result" ||
       ! grep -q '^Status: ok' "$isolated_result" ||
       ! consumer_after=$(timeout 20s adb shell pm path --user 0 "$consumer_package") ||
       [ "$consumer_before" != "$consumer_after" ]; then
      echo "The isolated VPN preview did not launch alongside the existing Consumer APK." >&2
      result=1
    fi
    if ! timeout 30s adb uninstall "$isolated_preview"; then
      echo "Could not remove the disposable isolated VPN preview." >&2
      result=1
    fi
  else
    result=1
  fi
fi
if [ "$result" -ne 0 ]; then
  adb logcat -d -v brief -s SentinelCredentialTest:I | tee "$results_dir/credential-test-progress.txt" || true
  adb logcat -b crash -d -v threadtime | tee "$results_dir/instrumentation-crash-log.txt" || true
  adb logcat -b all -d -v threadtime > "$results_dir/instrumentation-logcat.txt" || true
  adb shell dumpsys activity activities > "$results_dir/instrumentation-activities.txt" 2>&1 || true
  adb shell dumpsys activity lastanr > "$results_dir/instrumentation-last-anr.txt" 2>&1 || true
  adb shell dumpsys package com.bobsome1.watchdawg.sensor > "$results_dir/instrumentation-package.txt" 2>&1 || true
fi

exit "$result"
