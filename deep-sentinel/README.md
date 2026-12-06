# Deep Sentinel

This directory currently contains reference logic only. It is not an Android security product and does not enforce operating-system permissions or network policy.

Run the available tests with:

```sh
node --test deep-sentinel/*.test.mjs
```

`policy.mjs` is a deterministic deny-by-default policy example. Its caller-supplied inputs are synthetic and must not be treated as authenticated Android state. `correlate.mjs` accepts only explicitly verified, allow-listed metadata observations and emits `inferred_risk` findings. It neither proves compromise nor attributes activity to a person. Neither module is integrated with the Android app yet.

Consumer installation cannot silently grant one app authority to revoke another app's camera, microphone, location, or permission grants. Consumer mode must say `monitoring only`, `unsupported`, or `unverified` unless an Android API actually enforces and independently verifies the capability. Managed restrictions require Android Enterprise device-owner provisioning. Hardened mode requires a separately validated AOSP build and is out of scope for ordinary Play or APK installation.

Next implementation gate: integrate a narrowly scoped native Android VPN prototype with explicit owner consent, safe teardown, IPv4/IPv6 and DNS tests, application attribution where supported, and no payload retention. Do not present a prototype as a complete outbound firewall. Preserve emergency calling, accessibility, owner recovery, and existing app functionality. Do not install a TLS interception CA.

Managed mode must verify each `DevicePolicyManager` restriction separately. Camera, microphone, telephony and screen-capture coverage are not interchangeable. Hardened-mode evaluation must keep modem, carrier, NFC, USB, Bluetooth and tethering as separate boundaries. No comprehensive-visibility claim is permitted.

Release acceptance still requires expiry, lock, reboot, process-death, existing-flow teardown, IPv4/IPv6, DNS, VPN conflict/failure, emergency calling, accessibility, owner recovery, tamper evidence, and sensitive-data redaction tests on authorized emulators and a physical Pixel 7 Pro. No production deployment or device changes have occurred.

## Android dashboard preview

In the Android Sensor app, choose **Open Deep Sentinel** and confirm the device
credential. The preview reads device credential posture and counts of enabled
accessibility services and active administrators for the current Android user.
It stores and transmits none of these observations. The dashboard locks when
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
   testing a configuration change, make it through Android Settings, return,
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
