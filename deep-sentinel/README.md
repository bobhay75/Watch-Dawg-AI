# Deep Sentinel

Deep Sentinel is an in-development Android dashboard integrated into the existing Watch-Dawg Sensor app, alongside deterministic reference policy and event-correlation code. The current consumer preview can review Android-reported settings, require device-credential confirmation for its own dashboard, and record encrypted local posture evidence on owner request. It is not a system-wide Android security firewall: it does not enforce other apps' sensor permissions, filter network traffic, or provide emergency lockdown.

Run the available tests with:

```sh
node --test deep-sentinel/*.test.mjs
```

See the [security architecture and current trust boundaries](../docs/DEEP-SENTINEL-SECURITY-ARCHITECTURE.md) and the [execution ledger](../docs/DEEP-SENTINEL-EXECUTION.md) for verified progress and remaining release gates.
See the [preview privacy policy](../docs/DEEP-SENTINEL-PRIVACY.md) for evidence retention and export details.

`policy.mjs` is a deterministic deny-by-default policy example. Its caller-supplied inputs are synthetic and must not be treated as authenticated Android state. `correlate.mjs` accepts only explicitly verified, allow-listed metadata observations and emits `inferred_risk` findings. It neither proves compromise nor attributes activity to a person. These two reference modules are not integrated with Android event sources.

Consumer installation cannot silently grant one app authority to revoke another app's camera, microphone, location, or permission grants. Consumer mode must say `monitoring only`, `unsupported`, or `unverified` unless an Android API actually enforces and independently verifies the capability. Managed restrictions require Android Enterprise device-owner provisioning. Hardened mode requires a separately validated AOSP build and is out of scope for ordinary Play or APK installation.

An isolated API 35 test app now exercises Android VPN consent, IPv4/IPv6 UDP owner attribution, explicit teardown, and a separate checksum-pinned native tunnel fixture for synthetic UDP, DNS, and TCP. These fixtures do not enable filtering in the Consumer app or prove product-boundary leakage, revocation, process-death, or network-transition handling. The next gate is to validate those failure paths and integrate policy with a forwarding path before changing NetGuard from `unsupported`. Preserve emergency calling, accessibility, owner recovery, and existing app functionality. Do not install a TLS interception CA.

Managed mode must verify each `DevicePolicyManager` restriction separately. Camera, microphone, telephony and screen-capture coverage are not interchangeable. Hardened-mode evaluation must keep modem, carrier, NFC, USB, Bluetooth and tethering as separate boundaries. No comprehensive-visibility claim is permitted.

Release acceptance still requires expiry, lock, reboot, process-death, existing-flow teardown, IPv4/IPv6, DNS, VPN conflict/failure, emergency calling, accessibility, owner recovery, tamper evidence, and sensitive-data redaction tests on authorized emulators and a physical Pixel 7 Pro. No production deployment or device changes have occurred.

## Android dashboard preview

In the Android Sensor app, choose **Open Deep Sentinel** and confirm the device
credential. The preview reads device credential posture and counts of enabled
accessibility services and active administrators for the current Android user.
On-demand review screens show Android-reported sensor permission grants,
debugging settings, and the default dialer and messaging apps.
The dashboard reads these observations on demand. BlackBox retains a record only when the owner explicitly requests it. The dashboard locks when
you leave it, after 60 seconds, or when you select **Lock dashboard**.
On Android 10 and newer, it also locks when another activity becomes the
active one during split-screen use.
Authenticate again to reopen it. The dashboard requests Android secure-window
protection. Its runtime behavior and coverage require on-device validation.

Use the [Sensor build instructions](../android-sensor/README.md) for development
builds. A device with an Android screen lock is required for the dashboard.
The reference policy and correlation engine are not wired to Android in this
preview. The dashboard reports the unavailable enforcement capabilities.

### Preview recovery

If the dashboard locks while you are reviewing settings, reopen it and confirm
the current Android screen-lock credential. If Android will not accept the
credential, use the device owner's documented Android account or device
recovery procedure. Deep Sentinel cannot reset the device credential.

If you applied a microphone denial in the enrolled Managed test preview, unlock
the dashboard and open **Review Managed preview policies**. Select **Review an
app’s microphone permission**, enter the same package, and confirm **Clear
microphone denial**. The affected app may need to request the permission again
through Android. See the [Managed preview scope and recovery guidance](../docs/DEEP-SENTINEL-SECURITY-ARCHITECTURE.md#managed-preview).

To review an unexpected VPN or a changed default phone or messaging app, use
the relevant Android Settings link from the dashboard or communication
posture screen. Opening Settings locks the dashboard. Android manages VPN
and default-app changes, including any restrictions from a device owner.

If evidence verification fails, preserve any previously exported copies and
report the affected app version and error. If the app is still able to verify
and export the journal, save the signed export before reinstalling. Clearing
Watch-Dawg Sensor storage or uninstalling it can remove data used by other
Watch-Dawg features as well. Store exported copies separately before removing
the test installation.

### Pixel 7 Pro preview acceptance

For the Consumer dashboard checklist, use the [debug-signed Android test APK
and checksum](https://github.com/bobhay75/Watch-Dawg-AI/actions/runs/47669312995/artifacts/15996202861).
Verify `app-debug.apk` against the included `SHA256SUMS` before installation.

Use a test installation and a device with a known screen-lock credential.
If an existing installation uses a different signing certificate, use a
separate test device or preserve its local evidence before replacing it.

1. Open **Deep Sentinel** from Watch-Dawg Sensor. Confirm the dashboard starts
   locked. Cancel the system credential prompt and confirm posture remains hidden.
2. Authenticate and compare the displayed posture with Android Settings. If
   testing a configuration or permission change, make it through Android Settings, return,
   authenticate and check the updated value. Restore any changed settings.
3. Verify manual lock and the 60-second timeout. Authenticate again, switch to
   another app and return, and verify the dashboard is locked. Repeat with a
   screen lock and after reboot.
4. Try a screenshot, screen recording and the recent-apps preview using only
   the test dashboard. Record what the Pixel actually shows for each attempt.
5. Check both themes, large display and font sizes, and TalkBack focus order.
   Confirm that the original Sensor and Survival OS entry points still work.
6. From **Review network activity**, open **Review VPN in Android Settings**
   and return. Confirm the dashboard is locked and the countdown is hidden.
   Repeat with the default-app settings link on the communications screen.
   Compare the reported default phone, system phone, and messaging apps with
   Android Settings where available.
7. On a dedicated test installation, use an authorized test overlay that can
   appear over an ordinary test window. With the overlay still active, verify
   the locked dashboard, unlocked dashboard, and evidence dialogs individually.
   Record whether the overlay is suppressed and whether unobscured touch and
   TalkBack activation still work. Remove the test overlay afterward.

With the authorized Pixel connected and the exact single APK available, capture
the build record from the repository root:

```sh
python3 android-sensor/scripts/ci/record-pixel-build.py --serial "$PIXEL_ADB_SERIAL" +  --apk "$PIXEL_INSTALLED_APK" --expected-sha256 "$PIXEL_EXPECTED_APK_SHA256"
```

Set `PIXEL_EXPECTED_APK_SHA256` from the verified test artifact's checksum file.
The preflight verifies the supplied and installed APK hashes and prints the device model,
Android version, build ID, and security patch level without the ADB serial.
When Android reports them, the record includes ABI, verified boot state, and
memory page size for native compatibility testing.
For the separate Managed preview package, pass `--edition managed-preview`
and point `PIXEL_INSTALLED_APK` to the exact Managed preview APK.
For each check, retain the edition, APK digest, observed behavior, and a
Pass, Fail, or Not run result. Record the reason for any skipped check.
Exclude credentials and personal screen contents from screenshots or logs.
These checks cover the preview dashboard. Full release acceptance
also requires the networking, communications and enforcement gates in the
[execution ledger](../docs/DEEP-SENTINEL-EXECUTION.md).

### Managed preview acceptance and recovery

Use a dedicated, authorized test Pixel 7 Pro already provisioned with the
Managed preview as Android device owner. Confirm access to the Android device
credential and the test device's existing management recovery procedure before
applying a policy. Use only test apps and synthetic content.

1. Run the edition-specific preflight and record the APK digest. Launch Deep
   Sentinel while locked and confirm policy controls are hidden. Cancel the
   credential prompt, then authenticate and open **Review Managed preview
   policies**.
2. With all Watch-Dawg policies clear, check that a test app can open the camera and
   request screen sharing. Do not capture photos or share actual screen
   content. Confirm each baseline before testing its restriction.
3. Apply the camera restriction and verify **Camera access · Policy set** and
   the camera test app's explicit policy denial. Clear the restriction and
   confirm the camera can open again.
4. Apply the screen-capture restriction and verify **Screen capture · Policy
   set** and Android's explicit screen-sharing denial. Reboot the test device,
   unlock it, and confirm the policy is still set after fresh authentication.
   Clear the restriction and confirm the test app can request screen sharing
   again. Cancel the system prompt without sharing the screen.
5. In **Sensor permission review**, record the baseline location sharing
   restriction. Apply the location sharing restriction and check **Location
   sharing · Policy set** and the effective user restriction in **Sensor
   permission review**. Clear the restriction and verify the baseline in the
   same review. Use only settings readbacks for this check.
6. In **Review an app for containment**, select an eligible test app and
   confirm its Android package, UID, and signer. Cancel the first suspension
   prompt and check that the app still opens. Confirm suspension and verify
   Android blocks it from opening. Check access to the default dialer,
   messaging, home, and enabled accessibility services through the authorized
   test setup. Resume the app from the same review and confirm it opens again.
   Record the evidence under `managed_app_containment`.
7. Confirm all Watch-Dawg policies read **Policy clear**, verify the device's
   camera and capture baselines again, and record the result for each test.
   If an action fails, use the authenticated policy screen to clear the
   restrictions. If the screen is unavailable, use the test device's existing
   management recovery procedure.

### App identity review

From the authenticated dashboard, open **Review app identity** and enter an
Android package name from the permission review. Android reports the app's UID
and current signing certificate fingerprints. You can save or remove a local
reference for future comparisons. A match means the UID and signer information
match the saved observation. **View saved app baselines** lets you reopen or
remove a reference even if Android no longer reports the app. App identity
references are for monitoring.

### Deadbolt dashboard lockdown

Choose **Engage Deadbolt** on the authenticated dashboard to end the current
session and revoke pending evidence export. The lockdown is saved locally and
applies to the Deep Sentinel dashboard. Previously stored BlackBox evidence
remains on the device. To recover, reopen Deep Sentinel and select **Recover
Deadbolt with Android screen lock**, then complete Android's credential prompt.
Emergency calling and device-wide network or sensor settings are outside this
dashboard control.

On the authorized Pixel, verify recovery after stopping and reopening the app
and after reboot. Cancel the first recovery prompt and confirm the dashboard
stays locked. After a successful recovery, reopen the app and check that the
normal credential prompt returns and prior BlackBox records remain available.

### BlackBox posture evidence

Choose **Record current posture** while the dashboard is unlocked. The record
contains the capture timestamp, policy version, credential-presence status,
and two Android-reported counts. **Review evidence** verifies and displays the
ten most recent records. Retention defaults to 32 records and can be set to
16, 32, or 128. Export before reducing retention if older records need to be
preserved.

The app encrypts its local evidence journal with AES-GCM using a dedicated
Android Keystore key. Each record carries a sequence and a SHA-256 link to
its predecessor. **Export signed evidence** writes readable signed JSON to a
file provider you select. The export identifies the app installation by its
existing Sensor signing public key. Verify the export signature over the
decoded `signed_payload` using the independently enrolled public key and
compare the record links to any earlier export. A retained journal can begin
after sequence 1. The journal cannot independently establish whether an entire
valid older file was restored or a file was deleted. Record timestamps use
the device wall clock.

On a test installation, record two entries, verify they appear in order and
export them to local device storage. Reopen the dashboard after reboot and
check that the entries still appear after authentication. Verify that
canceling the file picker writes no evidence and that an expired session
requires a new export request.

For the retention test, use an authorized test installation with synthetic
records. Record at least 17 entries with the 32-record limit. Export a copy,
then choose **Evidence retention**, select **16**, and cancel at the confirmation.
Confirm that the previous sequence range is still present in a new export.
Repeat and apply the change. Export again and verify that the chain contains
the newest 16 records and that the sequence and boundary hashes agree with
the retained section of the earlier export. Reopen the app and confirm the
16-record setting persists.

To verify an export offline, use the fingerprint from the device's
independently authenticated Sensor enrollment record:

```sh
node deep-sentinel/verify-evidence.mjs --key-id ENROLLED_SHA256 deep-sentinel-evidence.json
```

The verifier returns the retained sequence range and boundary hashes. Save
the final sequence and hash if later exports need to be compared for
continuity.

Check a later export against the last verified checkpoint with:

```sh
node deep-sentinel/verify-evidence.mjs --key-id ENROLLED_SHA256 \
  --after-sequence LAST_SEQUENCE --after-hash LAST_HASH later-evidence.json
```

The later export must contain new records and link to the saved hash. If
retention removed the records needed to prove continuity, the check reports a
gap. Keep the checkpoint independently of the later export.

## NetGuard tunnel candidate

The offline policy can supply default-deny and exact-destination decisions.
Android would still need to identify the source app, manage owner consent and
VPN lifetime, and enforce those decisions before opening an outbound socket.

The Linux smoke test exercises HEV Socks5 Tunnel 2.20.0 at
`75dbc1e9ace6c70d3d1b94df7c283efe1de7effc`. It uses a Unix socket pair as
the packet interface and a fixture SOCKS listener on loopback. Synthetic IPv4
and IPv6 UDP packets make a round trip without sending them to a remote host.
The fixture also verifies shutdown of the native worker.

From a separate checkout of the pinned upstream source with its pinned
submodules initialized, run `make shared`. From this repository, run the
fixture with `hev` set to the absolute path of that upstream checkout:

```sh
LD_LIBRARY_PATH="$hev/third-part/yaml/bin:$hev/third-part/hev-task-system/bin:$hev/third-part/lwip/bin" \
  timeout 20 python3 deep-sentinel/tools/test-netguard-tunnel.py "$hev/bin/libhev-socks5-tunnel.so"
```

The release AAR contains arm64-v8a and x86_64 libraries for Pixel and emulator
testing, plus x86 and armeabi-v7a. The upstream Android build targets API 29.
The JNI start result reports that the worker thread was created. Android
readiness and teardown need separate verification before use.

A standard SOCKS request carries the destination and lacks the original
Android source UID. Any multi-app design needs attribution before forwarding.
The first Android trial should use a dedicated test app, explicit VPN consent,
protected outbound sockets, and the loopback fixture before testing external
forwarding and DNS on an authorized device.

For Android ABI validation, the hosted emulator runs a separate API 29+
fixture app. Its native tests load the checksum-verified AAR and send
synthetic IPv4 and IPv6 UDP, DNS, and TCP traffic through a socket pair with a
loopback SOCKS endpoint. Its platform tests use Android VPN consent and two
reserved host routes to check owner attribution and lifecycle events. The
separately installed peer package exercises the consent prompt when a second
VPN requests activation. The Watch-Dawg Sensor APK excludes both fixtures.

To compile this optional fixture with an already verified release AAR, run
from `android-sensor`:

```sh
gradle -PnetGuardFixtureAar=/absolute/path/to/hev-socks5-tunnel.aar \
  :netguard-fixture:assembleDebug :netguard-fixture:assembleDebugAndroidTest
```

Run the platform cases on a fresh disposable emulator with no active VPN and
no previously granted fixture VPN consent. The CI runner verifies the fixture
AAR checksum, starts the loopback egress observer, and installs the peer before
starting instrumentation:

```sh
bash scripts/ci/run-deep-sentinel-instrumentation.sh
```

### Release manifest

The Android CI run preserves a `deep-sentinel-source-validation` artifact
with the reproducible source archive, a filename-relative checksum, and the
checked-out commit and tree. For pull requests this identifies GitHub's
tested merge commit. Generate the public source archive from the actual
release tag after the production gates pass.

After the release gates pass and the authorized release tag exists, run
`android-sensor/scripts/ci/write-release-manifest.py --help` with Python 3.11
or newer from the repository. Supply the signed APK and App Bundle, approved
signer certificate digests, exact version, tagged source archive, and CycloneDX
SBOM. Supply the unsigned APK and App Bundle, CI build-origin and checksum
evidence from an independently verified workflow artifact, and the physical
Pixel preflight and acceptance report for that exact
signed Consumer APK. The tool invokes the signed-artifact gate and requires the same pinned
`BUNDLETOOL_JAR` and Android SDK tools. Its JSON output records artifact sizes
and SHA-256 hashes, the tag's commit and tree, the expected signers, and
the physical preflight and report hashes.

The unsigned inputs can come from a reproducible local rebuild. The manifest
requires their hashes to match CI evidence for the tagged tree and checks the
signed artifact payloads against those unsigned inputs. It also verifies the
source archive against the local tag and compares
artifact identities and signatures. Keep the trusted CI build origin,
regression results, and physical test evidence with it to document which
source produced the binaries and what was validated.

After staging or production publication, download the four artifacts and their
manifest from the release page over HTTPS. Compare those copies using the
manifest preserved by release engineering:

```sh
python3 android-sensor/scripts/ci/verify-release-downloads.py \
  release/manifest.json downloaded/manifest.json downloaded
```

The verifier checks that the manifest matches byte for byte and that all four
artifacts match their expected sizes and SHA-256 digests.

To fetch and verify the served files directly, use curl 8.4 or newer and
the HTTPS URL for the downloads directory:

```sh
python3 android-sensor/scripts/ci/verify-release-downloads.py   release/manifest.json --https "$DEEP_SENTINEL_DOWNLOAD_URL"
```

The verifier checks the server certificate, requires a direct HTTPS response,
and validates the served manifest and artifact bytes.

To build an isolated staging directory from the verified release files:

```sh
python3 android-sensor/scripts/ci/prepare-distribution-staging.py \
  release/manifest.json release staging
```

The output path must be new. The command verifies the source and staged
copies, links all four artifacts and their checksums, and keeps the page's
`noindex` directive. Use existing staging access controls when hosting it.

Staging and production should each serve a release from its own versioned
directory. Keep the previous verified directory and trusted manifest
available. Before switching the product route, record the current target.
After switching, compare the page's version and all four HTTPS downloads
with the intended manifest. If a check fails, restore the previous product
route target and verify its page and downloads against its retained
manifest. Apply the change only to the dedicated Deep Sentinel route.

### Create a signed policy for the Android VPN preview

The test-only Watch-Dawg VPN Preview APK accepts a signed v1 policy for its installed app. Use the isolated test APK from a successful Deep Sentinel CI run for an authorized device, verify its included SHA-256, then install it with `adb install -t app-vpnPreview.apk`. Its separate package `com.bobsome1.watchdawg.sensor.vpnpreview` keeps its UID, policy, and evidence separate from the regular Watch-Dawg installation. Save `VPN-PREVIEW-ORIGIN` with the checksum and device record. If two CI builds use different debug certificates, Android requires removing the older test-only preview before installing the new one. Export any test evidence you need before removing it. On the authenticated dashboard, open **Review app identity** to read the app's Android UID and certificate SHA-256, or read those values directly from your authorized test device. Use the Android certificate fingerprint in the rule. Use the separate policy public key fingerprint when enrolling the policy signer.

Save an unsigned policy locally and replace the example identity and destination with values for your device and an endpoint you control.

```json
{
  "revision": 1,
  "rules": [
    {
      "package": "com.bobsome1.watchdawg.sensor.vpnpreview",
      "uid": 10123,
      "signer_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
      "ip_version": 4,
      "address": "192.0.2.10",
      "protocol": 17,
      "port": 51883,
      "allow_in_background": false
    }
  ]
}
```

With Python 3 and OpenSSL installed, sign on your own computer using a P-256 PEM key. Keep private keys outside this repository.

```sh
python3 deep-sentinel/tools/sign-netguard-policy.py policy-input.json \
  --key /path/to/local-netguard-signing-key.pem > signed-policy.json
```

On the app's NetGuard signer screen, enroll `signer_public_key` and set the minimum revision. Compare the displayed signer SHA-256 with `signer_sha256`. Import the exact text of `policy_json` and the Base64 `signature`. Compare the review digest against `policy_sha256` before confirming. For example, `jq -j .policy_json signed-policy.json` emits the exact signed bytes. Increase the revision on later imports. The preview requires Android VPN consent and only activates for the Watch-Dawg app. TCP, automatic upstream switching, Android always-on, and VPN lockdown remain outside the preview.

For a physical-device UDP smoke test, use one non-DNS UDP destination in the signed policy. On an authorized host reachable from the Pixel's Wi-Fi network, bind the listener to that host's exact local IP and the signed UDP port.

```sh
python3 deep-sentinel/tools/netguard-echo-check.py 192.0.2.10 51883
```

Replace the example IP with the authorized test host's address. Start the preview, unlock the dashboard, open **Review network activity**, and use **Send VPN test datagram**. Confirm that the displayed destination matches the listener. Save the host's observation JSON and record whether the app displays **VPN test reply matched.** The listener echoes one synthetic datagram and records only its size and whether it was observed. Record the tested APK and Android build with the Pixel preflight script. This smoke test covers one authorized UDP exchange. The physical acceptance matrix also covers denied traffic, shutdown, reboot, network transitions, and recovery.

For a denied-port check on the same host, use **Test a denied VPN port** and read the exact port in the confirmation. Start a separate listener on that port with `--expect-absent` before confirming. The preview uses UDP port `25183` for this check, or `25184` if the signed policy uses `25183`.

```sh
python3 deep-sentinel/tools/netguard-echo-check.py 192.0.2.10 25183 --expect-absent --timeout 15
```

When the observation window closes, save its JSON alongside the successful echo control. A client timeout verifies only that no reply returned. If the host records `"observed": true` for the denied-port probe, treat the case as failed.
