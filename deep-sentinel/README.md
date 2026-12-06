# Deep Sentinel

Deep Sentinel is an in-development Android dashboard integrated into the existing Watch-Dawg Sensor app, alongside deterministic reference policy and event-correlation code. The current consumer preview can review Android-reported settings, require device-credential confirmation for its own dashboard, and record encrypted local posture evidence on owner request. It is not a system-wide Android security firewall: it does not enforce other apps' sensor permissions, filter network traffic, or provide emergency lockdown.

Run the available tests with:

```sh
node --test deep-sentinel/*.test.mjs
```

`policy.mjs` is a deterministic deny-by-default policy example. Its caller-supplied inputs are synthetic and must not be treated as authenticated Android state. `correlate.mjs` accepts only explicitly verified, allow-listed metadata observations and emits `inferred_risk` findings. It neither proves compromise nor attributes activity to a person. These two reference modules are not integrated with Android event sources.

Consumer installation cannot silently grant one app authority to revoke another app's camera, microphone, location, or permission grants. Consumer mode must say `monitoring only`, `unsupported`, or `unverified` unless an Android API actually enforces and independently verifies the capability. Managed restrictions require Android Enterprise device-owner provisioning. Hardened mode requires a separately validated AOSP build and is out of scope for ordinary Play or APK installation.

Next implementation gate: integrate a narrowly scoped native Android VPN prototype with explicit owner consent, safe teardown, IPv4/IPv6 and DNS tests, application attribution where supported, and no payload retention. Do not present a prototype as a complete outbound firewall. Preserve emergency calling, accessibility, owner recovery, and existing app functionality. Do not install a TLS interception CA.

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
Authenticate again to reopen it. The dashboard requests Android secure-window
protection. Its runtime behavior and coverage require on-device validation.

Use the [Sensor build instructions](../android-sensor/README.md) for development
builds. A device with an Android screen lock is required for the dashboard.
The reference policy and correlation engine are not wired to Android in this
preview. The dashboard reports the unavailable enforcement capabilities.

### Pixel 7 Pro preview acceptance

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

Record the APK SHA-256, Android version and build ID, observed results and any
failures. These checks cover the preview dashboard. Full release acceptance
also requires the networking, communications and enforcement gates in the
[execution ledger](../docs/DEEP-SENTINEL-EXECUTION.md).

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

To verify an export offline, use the fingerprint from the device's
independently authenticated Sensor enrollment record:

```sh
node deep-sentinel/verify-evidence.mjs --key-id ENROLLED_SHA256 deep-sentinel-evidence.json
```

The verifier returns the retained sequence range and boundary hashes. Save
the final sequence and hash if later exports need to be compared for
continuity.
