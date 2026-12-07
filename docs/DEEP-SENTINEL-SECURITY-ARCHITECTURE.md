# Watch-Dawg Deep Sentinel Security Architecture

**Status:** Consumer preview; implementation and release validation are in progress. This document describes the code at the current `deep-sentinel-v1` branch and does not certify it as a production security product.

## Security boundary

Deep Sentinel is currently a local Android posture dashboard with explicit capability reporting and owner-triggered evidence. Deadbolt protects the local dashboard and its export authorization. Other apps' runtime permissions, their network connections, carrier-side interception, and device-wide emergency lockdown are outside the current Consumer boundary. The VPN and native tunnel fixtures handle synthetic test traffic in isolated builds.

| Tier | Current state | Enforcement boundary |
| --- | --- | --- |
| Consumer | Preview | Reads Android-reported settings on demand; secure-window protection applies only to Deep Sentinel's own screen. |
| Managed | Test preview | A separate test build includes device-wide camera, screen capture, and location sharing restrictions, plus per-app camera, microphone, and background location controls and owner-confirmed app suspension. The Android 15 emulator verified the per-app permission changes, suspension, and recovery. Physical-device acceptance remains pending. |
| Hardened | Unsupported | No AOSP image, system service, SELinux policy, or kernel integration is implemented or validated. |

Every capability is labeled Enforced, Monitoring only, Disabled, Unsupported, Unverified, or Error based on the available evidence. A status shown for one boundary does not imply coverage of another boundary.

## Consumer components

1. **DeepSentinelActivity** requests Android screen-credential confirmation before showing posture. It requests `FLAG_SECURE` for its own window, locks on screen-off, backgrounding, explicit lock, and a 60-second timeout, and reads posture on demand.
2. **GateKeeper** keeps in-memory dashboard and export leases using Android monotonic elapsed time. Locking or leaving the activity revokes the dashboard session. These leases gate the app's own screens and do not authorize or revoke Android system permissions.
3. **Posture readers** query Android APIs for the current Android user's permission grants, accessibility services, device administrators, debugging toggles, package UID and signer identity, and default communication apps. The communications view shows read, receive, and send SMS grants for visible packages and opens Android's notification access settings for owner review. Availability varies by Android API and installed package visibility.
4. **BlackBox evidence** stores owner-triggered posture observations in the app's no-backup data directory. AES-GCM uses a non-exportable Android Keystore key; the bounded journal contains sequence, device wall-clock timestamp, policy version, credential-presence state, and accessibility/device-admin counts. A SHA-256 predecessor chain is checked on read. Signed export uses a separate installation-generated Android Keystore signing key, not the APK signing certificate, and writes only to the owner-selected file provider.
5. **Capability matrix** reports the implementation boundary and its limits from runtime state. It does not assert continuous monitoring where the app only reads settings on demand.

The evidence schema excludes credentials, verification codes, messages, sensor recordings, photographs, screen contents, and arbitrary free text. Recording is not continuous and requires an owner action. For local posture comparisons, the encrypted journal can attach the Android boot count and elapsed time. The signed export contains the wall-clock observation timestamps. Comparisons that require timing use elapsed time from the same boot.

## Network research and test fixtures

The Android Sensor code contains a bounded IPv4/IPv6 packet parser, an in-process default-deny policy core, and an Android flow-owner resolver. An emulator-only service in the debug variant feeds test-route TUN frames through all three. The API 35 emulator verified allow and deny decisions for UDP over both address families using Android's reported socket owner. The debug service also relays policy-authorized IPv4 UDP, including generated binary test datagrams, to the emulator host's local observer, and an approved synthetic IPv6 DNS question to an observer bound to IPv6 loopback inside the emulator. It rechecks authorization before writing a reply from the connected peer to TUN. Revocation closes the protected socket and removes the relay rule. The release variant excludes this service. Production forwarding still requires trusted runtime state and independent validation.

The isolated VPN Preview build contains an owner-activated VPN service. It requires an unlocked dashboard, a verified signed policy scoped exclusively to the installed Watch-Dawg app, and Android VPN consent. It handles at most two UDP exchanges concurrently and one per attributed flow, using protected sockets bound to the initial Android upstream. Excess work is dropped and counted separately from policy denials. The temporary packet buffers are cleared after the exchange. UDP DNS is limited to signed resolver routes, exact approved question names, matching direct A or AAAA answers, and empty NXDOMAIN replies. The preview closes an in-flight socket if Android reports upstream loss, blocking, or a changed route. TCP, other applications, always-on VPN, lockdown and automatic upstream switching are outside this preview. Android routes by destination address, so traffic using other protocols to those addresses can be interrupted. The authenticated network dashboard shows current-session payload byte and datagram counts and policy-denied frames. The counters clear on stop and contain no endpoints or payloads. Disconnect through the signer screen or Android VPN settings. Android 12 and newer can also stop the preview from its notification after unlocking the device, if notifications are available. The service is excluded from release packages. Hosted emulator runs exercise the owner workflow and independently observe its test traffic. Physical Pixel 7 Pro acceptance is pending.

The separate `netguard-fixture` application obtains ordinary Android VPN consent and routes only its own synthetic test traffic to reserved host addresses. API 35 instrumentation verified the active VPN's owner lookup for live IPv4 and IPv6 UDP tuples, explicit teardown, and Android's removal of the fixture VPN network after the separate worker was killed. Another isolated fixture passes synthetic IPv4/IPv6 UDP, DNS, and TCP packets through a checksum-pinned HEV tunnel library and loopback SOCKS peer. The fixtures use reserved addresses and a loopback peer. Android resolver policy, production enforcement, leakage prevention, and network-transition recovery still require validation.

## Trust assumptions and known limits

- The Android OS, PackageManager, Keystore, device-credential flow, and VPN consent dialog are trusted to report their documented state. A compromised OS or kernel is outside the Consumer app's trust boundary.
- `ConnectivityManager.getConnectionOwnerUid` provides an Android-reported owner for supported TCP/UDP tuples on API 29 and later when called by the active VPN app. It does not identify a human attacker or reveal carrier/modem activity.
- While the authenticated sensor review is open, EyeLock shows counts of camera availability reported by Android and MicLock shows the number of audio recording configurations visible to Watch-Dawg. Camera unavailability can indicate several conditions, including a busy camera. Neither count identifies the client or verifies foreground or background use. The review opens no sensor stream, retains no sensor content, and unregisters both callbacks when the owner leaves.
- `FLAG_SECURE` protects Watch-Dawg's own window through Android-supported capture paths. On Android 15 and newer, the authenticated screen-protection review observes whether Android reports Watch-Dawg visible in a recording. This visibility signal covers the app's own UI. Casting outside that scope, external cameras, and modified-OS capture remain outside its coverage.
- The evidence chain detects inconsistent records within a retained journal. Since retention may discard older entries, the first retained record may reference an unavailable predecessor. Device wall-clock timestamps can change. A valid older encrypted file restored as a whole cannot be distinguished without an external checkpoint.
- The export signing key identifies an installation key, not the real-world owner or APK publisher. Verification requires an independently trusted copy of the matching public key.
- A local VPN can observe only traffic routed through its interface and only the metadata supported by the enforcement path. Bluetooth, USB, NFC, tethering, cellular/modem signaling and carrier-side routing remain separate boundaries.

## Future enforcement requirements

Before the Consumer NetGuard capability can leave Unsupported, the product must integrate the active VPN service with OS-derived app attribution, exact identity/rule checks, temporary monotonic authorization, default-deny forwarding, existing-flow termination, and safe error handling. Tests must cover TCP, UDP, DNS, IPv4, IPv6, fragmentation, process death, service revocation, VPN conflict/failure, reboot, network transitions, leakage, emergency communication and recovery on supported emulators and an authorized Pixel 7 Pro. Do not retain packet payloads or install a TLS interception certificate.

The NetGuard packet gate requires exact names from the application and resolver
rule for plain UDP A and AAAA queries to port 53. The signed rules bind those
names to the permitted resolver and Android signing identity. The debug relay
validates direct address replies or empty NXDOMAIN against
the original transaction and question before tunnel reinjection. Alias
resolution, extra sections, DNS over TCP or encrypted transports, and DNSSEC
validation remain outside the fixture's coverage.

Resolver rules can require a short-lived authorization for an exact local
socket. This mode denies DNS before the lease and after its expiry. An
overlapping standing rule cannot bypass it.

Managed restrictions must be implemented and verified one API at a time under Android Enterprise device-owner enrollment. Hardened mode requires a reproducible AOSP-compatible build and separate validation of SELinux, kernel, modem, hardware sensor isolation and update/recovery boundaries. Neither tier may be advertised as available until those checks pass.

## Reporting and release

Report vulnerabilities through the repository's [security policy](https://github.com/bobhay75/Watch-Dawg-AI/security/policy). The current preview page is noindex and no production site or release artifact is published by this implementation. Release requires a reviewed threat model, privacy disclosures, signed APK/AAB, SBOM, checksums, versioned source, tested rollback, physical-device acceptance and verified staged deployment. Current gate status is maintained in [the execution ledger](DEEP-SENTINEL-EXECUTION.md).

## Android artifact signature verification

Run the release signature verifier against the exact APK and App Bundle intended for distribution. Supply both expected signing certificate SHA-256 fingerprints from an independently approved source. Separate pins support a different App Bundle upload certificate. Verify before publishing checksums or uploading the release artifacts.

```sh
APKSIGNER=/path/to/android-sdk/build-tools/35.0.0/apksigner \
ZIPALIGN=/path/to/android-sdk/build-tools/35.0.0/zipalign \
AAPT=/path/to/android-sdk/build-tools/35.0.0/aapt \
BUNDLETOOL_JAR=/path/to/bundletool-all-1.17.1.jar \
  bash android-sensor/scripts/ci/verify-signed-release.sh \
  /path/to/release.apk /path/to/release.aab \
  "$APK_CERT_SHA256" "$AAB_CERT_SHA256" "$VERSION_CODE" "$VERSION_NAME"
```

The verifier checks APK ZIP alignment, the App Bundle’s 16 KiB alignment setting, and native ELF load segments using `readelf`, uses Android's APK verifier, checks that every App Bundle payload entry has the pinned signer, checks the approved app version and package in both artifacts, and checks both archives for fixture code. It requires JDK 17 or newer, Python 3, and the official bundletool 1.17.1 release. The verifier checks the bundletool SHA-256 before running it. The verifier reads public certificates and artifacts only.

## Pixel 7 Pro build preflight

The Consumer release manifest requires physical acceptance for the exact
signed Consumer APK that will be distributed. Obtain the owner's authorization
and sign the candidate APK and App Bundle in the approved signing environment.
Verify both signatures against their pinned public certificate fingerprints
before installing the candidate on the test device. For the release case,
use `--edition consumer` in both the preflight and report verification and keep
the candidate APK unchanged through staging. A rebuilt or re-signed APK has
a different checksum and requires new acceptance evidence. The separate VPN
and Managed preview reports apply to their own packages.

Before running physical acceptance cases, use Python 3.11 or newer and ADB to identify the authorized Pixel 7 Pro and check the exact single APK installed in the primary Android user. The example uses the isolated Consumer VPN Preview. Set `VERIFIED_APK_SHA256` to the APK checksum recorded for the verified test artifact. Keep the resulting JSON with the executed test evidence.

```sh
python3 android-sensor/scripts/ci/record-pixel-build.py \
  --serial "$AUTHORIZED_PIXEL_ADB_TARGET" --apk /path/to/app-vpnPreview.apk \
  --edition consumer-vpn-preview --expected-sha256 "$VERIFIED_APK_SHA256" \
  > pixel-build-preflight.json
```

The preflight records Android build and security patch information and the installed APK SHA-256. The ADB selector is omitted from the output. This records the test environment and artifact identity. Functional acceptance still requires executed cases and observed outcomes.

### Physical acceptance records

Use the independently published artifact checksum with `record-pixel-build.py --expected-sha256` and select the installed edition. The isolated test-only VPN Preview APK uses `--edition consumer-vpn-preview` and package `com.bobsome1.watchdawg.sensor.vpnpreview`. Consumer and Managed APK evidence has separate edition labels.

Treat each hosted preview as a separate test build. Android can reject an in-place update when a new CI run uses a different debug certificate. Compare the signer hashes in the verified origin files before upgrading. If Android rejects an update, keep the existing installation and export any evidence you need before replacing the isolated preview. Removing the preview erases its local policy, trust baselines and evidence. Verify the package name before uninstalling so the separate Watch-Dawg installation is preserved.

Record actual outcomes on the authorized Pixel. Keep attachments beside the report in a local evidence folder. Use only redacted test observations, synthetic data, and hashes. Include both the expected action and Android or independent host observations where a control crosses the device boundary.

| Case ID | Observation to record |
| --- | --- |
| `fresh_install_and_onboarding` | On a disposable Consumer installation, verify the first-run explanation, capability labels, and credential prompt before adding synthetic data. |
| `in_place_upgrade` | Start with a compatible prior Consumer build signed by the same release identity. Record synthetic history and retention, install the candidate over it without clearing app data, and verify the records and settings survive. Record both build identities. |
| `permission_denial_and_revocation` | Decline an optional permission, then grant and revoke it in Android Settings. Confirm the dashboard reflects each actual state and local history remains usable. |
| `offline_reconnect` | Disconnect the test device, verify local review and synthetic evidence remain usable, reconnect, and check for stale status or duplicated evidence. |
| `alert_accuracy` | Trigger a supported configuration change with an authorized fixture. Verify the reported change and capability status against Android Settings, then confirm stable settings produce no repeat alert. |
| `dashboard_authentication` | Valid credential unlocks the dashboard. Canceling or rejecting a credential leaves it locked. |
| `screen_lock` | Locking the device revokes the active dashboard authorization. Reopening requires the credential. |
| `deadbolt_recovery` | Deadbolt revokes active authorization. Owner-authenticated recovery restores only the documented controls. |
| `evidence_export_and_integrity` | Export synthetic events, verify the signature and chain independently, and reject a modified copy. |
| `evidence_deletion` | Cancel deletion and confirm records remain. Confirm deletion and verify history is empty and retention is preserved. Check that a prior export still verifies. |
| `process_restart` and `reboot_recovery` | Confirm policy and evidence recovery, no surviving temporary grants, and the documented Deadbolt state. |
| `accessibility_compatibility` | Verify consent, dashboard navigation, emergency control and recovery with the authorized accessibility setup. |
| `emergency_dialer_compatibility` | Verify Android emergency dialer access throughout. Use an authorized test facility for any live communication test. |
| `battery_and_performance` | Record idle and active runs with durations, battery deltas, and measured responsiveness against the target for the tested build. |
| `vpn_consent`, `vpn_ipv4_udp`, `vpn_ipv6_udp`, `vpn_dns` | For the VPN preview, exercise consent refusal and approval, independent IPv4 and IPv6 UDP echo, signed DNS names and a denied query or mismatched reply. |
| `vpn_temporary_lease` | For the VPN preview, verify that the host sees the owner-approved probe during the countdown, sees no unleased traffic before or after the grant, sees no further traffic on that test flow after manual revocation, and confirms the device does not return an echo sent after natural expiry. Record the dashboard state and independent host observations. |
| `vpn_upstream_loss`, `vpn_stop_and_service_revocation`, `vpn_process_termination`, `vpn_leakage_boundary` | For the VPN preview, observe Wi-Fi loss and replacement, explicit and platform shutdown, process loss, and independent packet presence or absence on the documented routes. |
| `managed_app_containment` | Using an eligible test app, record cancellation, effective suspension, and explicit recovery. Check that essential services remain available. |
| `managed_camera`, `managed_screen_capture`, `managed_location`, `managed_microphone`, `managed_policy_recovery` | For the Managed preview, record both observed restrictions and recovery, with essential services available. |

For scoped sensor observations, open the authenticated sensor review and record the Android-reported EyeLock availability and MicLock configuration counts. If using a separate authorized test app to exercise sensor activity, use synthetic input, close the test app, and record only changes Android actually exposes. Include feature availability and any unverified or error status. An unchanged count cannot establish that a sensor was idle. Keep these observations alongside the physical report.

For the lease countdown and manual revocation trial, run `netguard-echo-check.py` on the authorized host and the exact UDP address and port in the signed policy. Use `--lease` to echo the approved probe and `--hold-lease` in a separate trial to observe the probe while leaving its reply pending for owner revocation. Use `--late-lease` in the expiry trial to send the echo four seconds after the host receives the probe. Let the countdown expire and record whether the dashboard rejects the late reply. Keep the JSON result with the dashboard observation. The host helper records only a match and whether it replied. Use an independent host observation window for before- and after-lease traffic checks.

The report has schema `watchdawg.pixel-acceptance.v1`, the tested `edition`, the exact preflight file's `preflight_sha256`, and a `cases` object. Each entry in `cases` contains its actual `status`, an `observed` description and an `evidence` list of objects with a relative `path` and lowercase `sha256`. Use `passed` only for executed, successful cases.

```sh
python3 android-sensor/scripts/ci/verify-pixel-acceptance.py \
  --edition consumer-vpn-preview --apk /path/to/exact-tested.apk \
  --preflight pixel-build-preflight.json --report pixel-acceptance.json
```

The verifier checks required case records and attachment checksums against the tested build. The individual observations still require review before release authorization.

## Managed preview

The separately built `managedPreview` variant has its own application ID and a test-only Android device administrator. After an authorized test device is provisioned with this app as device owner, an Android credential unlocks the dashboard. The **Review Managed preview policies** screen lets the owner explicitly apply or clear camera, screen capture, and location sharing restrictions. Watch-Dawg reads back its own settings from Android after each change. The location control applies Android's user restriction for sharing location and can affect navigation. The controls appear only when Android reports the exact Watch-Dawg administrator as active and device owner.

To recover, unlock the dashboard, open **Review Managed preview policies**, and clear the applicable restrictions. Android policy settings can persist across an app restart. Managed preview controls are for authorized test devices pending Managed acceptance. The Consumer release archives exclude the preview administrator.

For per-app microphone review, open **Review Managed preview policies**, choose **Review an app’s microphone permission**, and enter the Android package name of an eligible test app. Confirm the displayed package, UID, and signer before choosing **Deny microphone permission**. A new restriction requires an authenticated dashboard session and a separate confirmation. The preview checks the selected app and Android's policy again before changing it. It excludes shared-UID and system apps, default and system dialers, apps that declare Android accessibility or Telecom services, and active administrators from new restrictions. Choose a test app that you do not rely on for communications or accessibility.

The same Managed review offers **Review an app’s camera permission** and,
on Android 10 and newer, **Review an app’s background location permission**.
Android 15 emulator tests verified that camera denial changed the target
app's permission while the device-wide camera policy stayed clear. Background
location denial preserved the target's coarse foreground location grant.
Clearing either denial returns the relevant permission policy to Android's
default state. The controls currently apply an owner-confirmed denial until
the owner clears it.

For GhostWatch containment, unlock the enrolled Managed preview, open
**Review Managed preview policies**, and choose **Review an app for containment**.
Enter the eligible test app’s package name and review its UID and signing
fingerprints. Choose **Suspend selected app** and confirm. To recover, open
the same package and choose **Resume selected app**. The dashboard reads the
effective suspension state from Android after each action. Suspension can
persist after closing the dashboard. A separate administrator may still
apply its own suspension.

The preview excludes system apps, shared UIDs, active administrators,
identified phone, messaging and home apps, and apps declaring accessibility
or Telecom services from new containment. It disables suspension when a
required role cannot be checked. The Android 15 emulator verified cancel,
suspend, and resume, plus continued emergency-number classification. Physical
emergency calls and essential-service compatibility still require acceptance.
[Hosted evidence](https://github.com/bobhay75/Watch-Dawg-AI/actions/runs/47725854400/artifacts/16018769356)

To reverse a microphone denial, return to the same package and choose **Clear microphone denial**. This clears the device-owner policy. The app may need to request microphone permission again through Android. Changes to app roles after denial, third-party communications dependencies, and emergency calling compatibility still require validation. Per-app live microphone attribution and temporary microphone authorization remain unimplemented. The Managed permission review does not open the microphone.

On Android 15 and later, the open NetGuard activity review can show a
low-severity notice when Android reports Watch-Dawg visible in a recording
and the active VPN preview has reached the owner’s cumulative UDP upload
threshold. The notice pairs current observations for the Watch-Dawg app and
its scoped VPN session. The cumulative counter can include traffic sent
before recording visibility changed. The preview does not capture media or
retain the notice.

### Signed NetGuard rule snapshots

The Kotlin policy engine can verify `SHA256withECDSA` signatures over UTF-8
Watch-Dawg canonical JSON under the `watch-dawg.netguard.rules.v1` format.
The snapshot covers its revision and the full ordered rule list. Trusted
configuration must supply the verification key independently of the snapshot.
The engine rejects malformed rules, signature failures, and revisions at or
below the last accepted value. Successful updates revoke outstanding leases.
The caller can supply a trusted minimum revision at startup, allowing the
engine to reload that revision and reject older snapshots. Tracking after
startup in the policy engine is in memory. The Android snapshot store records each newly accepted revision and payload digest in the separate signer enrollment file before committing the signed rules. A stale snapshot, a replacement at the same revision, or an interrupted write keeps forwarding inactive when it fails the cross-check. This detects replacement of the rules file while the enrollment record remains intact. Older staged policies keep their existing format until the owner imports a new revision. A signed non-DNS UDP rule can include `require_udp_lease` to deny the connection until an authenticated foreground lease names the exact local endpoint. When the preview has one signed non-DNS UDP destination requiring a lease, the owner can approve a dashboard probe. Android must attribute the connected socket to the signed identity before the app grants a three-second maximum lease. The dashboard displays the live lease countdown and lets the owner revoke it early. The probe revokes its lease when the exchange ends or the dashboard locks or loses focus. Other flows to the destination remain denied.
The authenticated Network activity screen can enroll a P-256 public key and
an independently supplied minimum revision. Compare the displayed SHA-256
fingerprint with the key owner's record before confirming. Android keeps the
confirmed values in app-private storage outside backups. App-private storage
replacement can still roll back local files. The same screen can import exact
signed JSON and its Base64 signature against the enrolled signer and revision
floor. The confirmation shows the verified revision and policy fingerprint.
It expires if the enrolled signer, revision floor, or staged revision changes
before the owner confirms.
Reopening the signer screen verifies the saved snapshot and shows its
revision or an integrity error. Before staging the first policy, an authenticated
owner can confirm a replacement key and revision floor. Replacing the signer
after staging a policy and production VPN enforcement remain pending.

### TCP tunnel dependency review

The isolated fixture uses HEV Socks5 Tunnel 2.20.0 at upstream commit
`75dbc1e9ace6c70d3d1b94df7c283efe1de7effc`. Its pinned Android AAR has SHA-256
`ae8a2e96b80b4eccccd037805a4bb4a278090c89dbcae8bc6fcb7634e9a255b9`.
The AAR declares a minimum of API 29. The Consumer dashboard declares API
26. Any production integration must preserve the existing dashboard's
Android version support or document a separately distributed VPN edition.

The four bundled Android ABIs have 16 KiB ELF load-segment alignment and
list only Android's libc, libm, and libdl as dynamic dependencies. This is
static binary evidence. Android loader and package alignment still require
testing on a 16 KiB device.

The pinned Android makefile compiles the tunnel and SOCKS core into the
shared object and links three static libraries. These are the Git revisions
and license paths in that source tree.

| Component | Git revision | License path |
| --- | --- | --- |
| HEV Socks5 Tunnel | `75dbc1e9ace6c70d3d1b94df7c283efe1de7effc` | `LICENSE` |
| HEV Socks5 Core | `b43fa857fb39c854da01d13bc55eded66b4f4a3b` | `src/core/LICENSE` |
| HEV Task System | `ded55c412b3951bc7decb5cb3b9135701e762998` | `third-part/hev-task-system/LICENSE` |
| lwIP | `8115cd6150ab32500db3d4d8bd8ad7ec6648534c` | `third-part/lwip/LICENSE` |
| YAML | `0c82efd10dc67b9e7f159d2c7f5d1dc3c1b5bc11` | `third-part/yaml/LICENSE` |

The Android makefile provides the source dependency inventory. The AAR's
checksum identifies the upstream prebuilt archive available to the local test
runner. CI builds all four ABIs from the pinned source with Android NDK r27d
and canonical source and toolchain paths. The complete locally built AAR
matched the hosted AAR at SHA-256
`2568dc70a4ed3bb0efea297cc19e1191fd75ba8f686eefb795d29c833aa249d2`.
The Android emulator exercised the source-built fixture. A separate,
test-only owner APK uses the same pinned source-built AAR and requires API 29
or later. It uses Android VPN consent and a signed exact host rule scoped to
Watch-Dawg. The test requests a short lease for the bound socket and matches one
fixed request and reply. Android attributes the opening to Watch-Dawg before the
relay connects. Hosted Android 15 instrumentation and an independent server
verified the isolated IPv4 exchange, rejection of an unleased connection, and
server-observed stream closure in run 47734783891. Run 47736978480 also verified
manual Revoke while the independent server held the reply open. Its measured
7 ms is the interval from host receipt to EOF in that emulator test. Run
47737572199 verified automatic expiry with a reply pending and no Revoke click.
The server observed EOF 2,693 ms after receiving the request. The native
worker is confined to the test-only APK. Physical loading, owner IPv6 TCP, and production TCP
forwarding remain pending.

For an authorized lab run, build `:app:assembleOwnerTcpPreview` with
`-PnetGuardOwnerTcpAar=/path/to/source-built.aar`. The build checks the pinned
SHA-256 digest above. Install the resulting test-only APK with
`adb install -t app/build/outputs/apk/ownerTcpPreview/app-ownerTcpPreview.apk`
from `android-sensor` on the authorized Android device. The package name is
`com.bobsome1.watchdawg.sensor.tcppreview` and it requires API 29 or later.

Enroll a test policy signer's public key in the authenticated dashboard and
import a signed rule for the installed test package's UID and signing
certificate. Use one exact numeric TCP endpoint on a server you control, with
`require_tcp_lease` enabled. The local `deep-sentinel/tools/sign-netguard-policy.py`
utility signs the canonical rule without uploading the private key. Use a
server that accepts the fixed ASCII request `NETGUARD-TCP` and replies with
`NETGUARD-TCP-RETURN`. Keep the server's receipt and EOF timing alongside the
app result.

On the signer screen, choose **Review limited TCP test** and approve the Android
VPN prompt. Unlock the dashboard again, open **Review network activity**, and
choose **Review TCP test exchange**. The session allows one fixed exchange.
Use **Revoke VPN test authorization** during the countdown to end the attempt,
or **Stop VPN preview** in the signer screen to remove its host route. Android
VPN settings can also disconnect it. The signed host route only covers this
app, and other traffic from this app to that IP can be interrupted while it is
active.

The pinned source contains MIT terms for the tunnel, its core, the task
system, and the YAML library, plus BSD three-clause terms for lwIP.
Android build files carry Apache 2.0 notices. The downloaded AAR contains no
standalone license files. Before any production packaging, inventory the
complete pinned source notices and static dependencies, include applicable
notices in distribution, and account for the native components in the SBOM.

After a damaged NetGuard snapshot, the authenticated owner can use **Recover staged VPN policy**. Set a new minimum revision above the highest revision in the trusted signing records. Review and confirm removal of the current snapshot. The application commits the raised floor before deleting the snapshot, retains the enrolled signer, and rejects imports below that floor. Replacing the signer after recovery preserves the floor. Older preview builds cannot read the recovery enrollment record and leave the VPN unavailable. Then import a signed replacement. This recovery invalidates forwarding under the current policy and requests that an active preview stop. BlackBox evidence and app trust baselines are kept.
