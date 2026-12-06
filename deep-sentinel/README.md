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
