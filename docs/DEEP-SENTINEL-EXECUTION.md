# Deep Sentinel Execution Ledger

**Status:** In progress; no release candidate exists.  
**Working branch:** `deep-sentinel-v1`  
**Starting PR:** [#38](https://github.com/bobhay75/Watch-Dawg-AI/pull/38)  
**Target product device:** Google Pixel 7 Pro  
**Last updated:** 2026-12-05 (America/Chicago)

## Verified starting state

- PR #38 is open against `main`. Its head is `adf54ef61a4b7639e47ed5fb753d87658b6ddb52`; it adds `deep-sentinel/README.md`, `policy.mjs`, and `policy.test.mjs` only.
- The PR description identifies this as an initial isolated policy prototype. It explicitly leaves native enforcement, trusted inputs, emergency exceptions, and device validation pending.
- The repository already contains `android-sensor`, an Android app and its own CI workflow. It is the Watch-Dawg Survival/telemetry app, not a Deep Sentinel enforcement implementation. Existing functionality must be preserved.
- The local workspace was initially empty; the repository was cloned to the task workspace on `deep-sentinel-v1`. No uncommitted changes were present before this work.
- No Android SDK, Gradle executable/wrapper, `adb`, or attached Pixel device is available in this environment. Android build, instrumentation, physical-device, signing, and production release claims are therefore unavailable at this stage.
- No changes have been made to `main`, public hosting, production services, release tags, or signing configuration.
- First implementation milestone is published to the PR branch as `126628e8c211b6d39f02009b7eb8b7914b48704b`. Local Git push was unavailable because no CLI credential is configured; the same tree was published with the connected GitHub Git-data API after verifying the expected branch head.
- On that commit, GitHub Actions `reference-tests`, `node`, `python`, `evidence`, and repository `test` checks completed successfully. Repository `operations-recovery` and `backend-integration` checks were still running at the last check. These are repository-wide checks, not Android enforcement validation.
- The follow-up workflow job reported a failure in the existing operations-recovery image scan: the pinned TLS proxy base still contained `busybox`/`ssl_client` 1.37.0-r31 and `libcrypto3`/`libssl3` 3.5.9-r0 even though the scanner reported fixes at 1.37.0-r32 and 3.5.10-r0. The proxy Dockerfile now requests those exact scanner-reported fixed versions; this remediation is awaiting a Docker build and rescan in CI.
- The Android regression job completed successfully on `e4b70a0d9502451d75b497ca12082b15db4285b9`: Android unit tests, lint, and debug APK assembly all passed for the existing `android-sensor` app. This does not validate Deep Sentinel Android code, which has not yet been added.
- The same repository-wide run failed the backend container scan. Trivy reported fixed-version findings for Debian `libssl3t64`, `openssl`, `openssl-provider-legacy`, and `libzstd1`; the backend Dockerfile now requests the scanner-reported fixed versions, awaiting CI build and rescan. The scan also reported unfixed high findings, so that gate may remain blocked after the fixed-version updates.

## Completed in this work session

1. Inspected PR #38, its changed files, repository tree, Android manifest/build configuration, and `android-sensor` workflow.
2. Ran the existing Deep Sentinel policy tests: **9 passed, 0 failed**.
3. Ran the repository Node test command (`npm test`): **58 passed, 0 failed**.
4. Added `deep-sentinel/correlate.mjs`, a deterministic metadata-only correlation function. It accepts only allow-listed event types and explicit verified sources, emits `inferred_risk` findings, and does not identify people or copy payload fields into findings.
5. Added correlation regression tests for all supported event pairs, unverified inputs, policy-violation threshold, and invalid options.
6. Added `.github/workflows/deep-sentinel.yml` so future PR changes to this directory run the reference tests.
7. Rewrote the Deep Sentinel README to state current limitations and separate Consumer, Managed, and Hardened expectations.
8. Ran the updated Deep Sentinel suite: **15 passed, 0 failed** (including the new correlation tests).
9. Re-ran the repository Node test command after the changes: **58 passed, 0 failed**; `git diff --check` passed.
10. Published the validated files to PR #38 at commit `126628e8c211b6d39f02009b7eb8b7914b48704b`; the PR remains open and draft.
11. Added an Android regression job to the Deep Sentinel workflow. It will run existing Android unit tests, lint, and debug assembly on the next PR commit; no Android checks have run yet.
12. Investigated the CI failure to its TLS proxy image scan and pinned the listed vulnerable Alpine packages to the fixed versions reported in the workflow log. Docker build and scan verification are pending CI.
13. Confirmed the existing Android app passes CI unit tests, lint, and debug assembly; this is only a baseline check.
14. Investigated the backend image scan failure and added updates/version assertions for the fixed Debian packages reported by Trivy. CI validation is pending; additional unfixed high findings remain in the report.

The new correlation tests and CI workflow passed GitHub Actions reference tests at commit `126628e8c211b6d39f02009b7eb8b7914b48704b`. The new Android regression job has not run yet. No native capability is implemented by these reference modules.

## Capability status

| Area | Status | Verified basis |
|---|---|---|
| Reference permission policy | Implemented as synthetic-input example | 9 Node tests passed before the current edits |
| Event correlation | Reference implementation tested | No Android observation source or app integration |
| Native Android UI | Consumer dashboard preview | Local posture, credential-gated session and module coverage labels. Device runtime acceptance pending. |
| GateKeeper permission enforcement | Unsupported | Ordinary app has no authority to revoke other apps' permissions |
| Camera/microphone/screen/location system-wide enforcement | Unsupported in Consumer tier pending API/device verification | Device-owner APIs and coverage have not been validated |
| NetGuard local VPN | Not implemented | No `VpnService` implementation present in starting PR |
| GhostWatch | Monitoring preview | Android-reported accessibility services and capabilities, active administrators, and debugging settings. No remote-access verdict or containment. |
| SignalGuard | Monitoring preview | Android-reported default phone and messaging apps. SIM, carrier, forwarding and message-relay coverage pending. |
| BlackBox encrypted evidence | Owner-triggered posture preview | Local encrypted chain, count retention and signed file export. Device validation and other module event inputs are pending. |
| Managed tier | Not implemented or provisioned | No device-owner enrollment evidence |
| Hardened AOSP tier | Not implemented | No AOSP image, kernel integration, or device validation |
| Release artifacts and public product page | Not started | No signed build or isolated staging verification |

## Blockers and owner actions

- **Physical-device acceptance:** Android tools were staged in task storage. This workspace has no accessible Pixel 7 Pro connection. When a test APK is ready, owner participation will be required to install and run the physical-device checklist or connect the device through an available authorized test environment. Do not treat emulator results as a substitute.
- **Release signing:** a production signature requires an owner-controlled signing setup. Never send private signing keys or passwords in chat. A protected CI secret or locally controlled signing process must be established before a signed release can be produced.
- Continue independent implementation and emulator/CI work while those owner actions are pending.

## December 6 native dashboard milestone

- Verified draft PR #38 against `main` at `3448fec`. Integrated remote branch updates through `b2d85be`, including the baseline Android workflow and backend and TLS proxy OS package fixes.
- Reran the Deep Sentinel reference suite (15 passing) and repository Node suite (58 passing). The first Node attempt lacked Playwright because the default npm cache was read-only. A clean install using a task-local cache resolved it.
- At `e4b70a0`, GitHub Actions passed the reference and Android regression jobs. The backend integration and operations recovery jobs failed their image vulnerability gates for patchable OS packages. The branch now contains targeted fixes. Retain both gates and verify the latest results before release.
- Added a non-exported Kotlin dashboard to the existing Android Sensor app. It uses Android credential confirmation, closes the local session when backgrounded or expired, and requests protection for its own window. It reads three local posture signals on demand and retains no observations.
- Added a locked-start and secure-window instrumentation test. The test checks the Android window flag and initial UI. This does not verify system-wide capture enforcement.
- Local Android validation passed under JDK 17 and Gradle 8.9. All 79 JVM tests passed, Android lint completed, both debug APKs assembled, and `apksigner verify` accepted both debug signatures. These are development builds.
- At `b2d85be` the hosted backend integration passed. Operations recovery progressed past its proxy scan and then failed in a disposable TLS request with `BrokenPipeError`. That failure remains a release blocker.
- Added an API 35 emulator instrumentation step to the Deep Sentinel workflow. Physical Pixel 7 Pro acceptance is a separate gate.

## December 6 posture evidence and CI fixes

- Added owner-triggered BlackBox posture recording with a dedicated Android Keystore AES-GCM key, atomic storage, a sequence and hash chain, bounded owner-selected retention, and an owner-directed signed file export. The journal detects edits to ciphertext and broken retained chains. Independent prior evidence is needed to detect whole-file deletion or rollback.
- Added three JVM evidence-chain tests and Android instrumentation for encryption, retained records, signature verification, and altered ciphertext rejection. Local Gradle validation passed 82 JVM tests, lint, and both debug APK builds.
- The initial hosted emulator run booted API 35 but could not instantiate the repository's legacy runner class. Corrected the package to `android.test.InstrumentationTestRunner`. Verify the rerun before recording device results.
- Operations recovery passed at `12a9ab0`. A prior run reached the missing-client-certificate check and encountered a broken pipe. A local full repeat was blocked in the disposable MongoDB image setup by the Cloud package relay.
- Sentinel's packaged image exposed the same OpenSSL and zstd findings as the backend image. Applied the package version floors to Sentinel and built a local image using a Cloud CA mount during pip installation. Verified the installed versions. The hosted Sentinel scan is the release gate.
- Confirmed that `bobsome1.com` serves Project Unveiled and that the Watch-Dawg repository's GitHub Pages site uses a separate hostname. Production distribution requires isolated staging and a release manifest.

## December 6 expanded posture and isolated site staging

- API 35 instrumentation passed the locked-start and secure-window flag test at `c4070fd`. Follow the latest workflow for expanded coverage.
- Reproduced the full synthetic operations recovery drill locally and passed mutual TLS, least privilege, failover, outage recovery and encrypted restore. The disposable MongoDB build needed a build-only Cloud CA mount readable by APT. Narrowly accepted broken-pipe closure in the missing-client-certificate probe while preserving certificate validation and the separate authenticated response check.
- Added credential-gated review of enabled accessibility service capabilities, active administrators, Developer Options and ADB settings, and default dialer and messaging apps. This review saves no package identifiers.
- Rebuilt the debug application and instrumentation APKs, ran all 82 Android JVM tests and lint, and verified the debug APK signature. The dashboard APK is available for authorized preview testing. SHA-256 `c02fd42070d535f90bdb2c802bf6ed6640dcd066e806ef780895f16a824c824b`.
- Staged `deep-sentinel/site/index.html` in the task's isolated preview. Chromium checked navigation and width at 320, 390, 768 and 1280 pixels. The staging page remains private and contains no production download links.
- At `3dd2ec4`, hosted Sentinel, Android Sensor, backend integration, operations recovery and reference validation passed. Follow the latest branch head for final check statuses.

## December 6 release-variant validation

- The API 35 hosted emulator passed both dashboard and BlackBox instrumentation at `3dd2ec4`. All 11 reported checks passed at `8a5b564`. Emulator coverage verifies initial lock state, the secure-window flag, encrypted retention, signed export, and ciphertext modification handling. Physical-device capture behavior and recovery remain pending.
- Added an offline export verifier requiring an independently enrolled signing fingerprint. All 18 Node policy, correlation and export verification tests passed. The separate repository Node suite passed 58 tests. The Python operations suite passed 39 tests with one existing deprecation warning.
- Added local review of visible Android camera, microphone, approximate and precise location, and background location permission grants. These views report permission state and do not establish live sensor use.
- Built unsigned release APK and App Bundle variants and checked ZIP integrity. The existing LiteRT-LM dependency contains Kotlin 2.4 metadata. Pinned Google's R8 9.1.29, which removed the Kotlin metadata warnings. R8 emitted two compatibility advisories about fallback from asynchronous class parsing. The unsigned build completed.
- Generated a CycloneDX 1.6 inventory of the ten resolved release components and locked the release runtime classpath. Trivy reported zero vulnerabilities for the Java packages it analyzed. It warned about third-party SBOM coverage and hash algorithms it does not consume. The tracked-tree secret scan reported zero findings, and npm audit reported zero findings. These checks do not establish coverage of all native dependencies or the full supply chain.
- The pre-integration preview APK SHA-256 was `f48523bac5f72a9a9dc5d8c12418ed8dd6dedfda109dfa108d305149d7e04447`. Build, test and SBOM artifacts in the task workspace are development evidence.
- Added hosted gates for unsigned release packaging, dependency inventory creation, high and critical SBOM findings, and tracked-source secret findings. These checks are engineering evidence. A release still requires signed production artifacts and physical acceptance.
- The `main` branch remained at `3448fec397958dea3058976d739b0d337c779611`. GitHub reported no classic protection or ruleset applying to `main`. The draft and explicit release gates remain in use.

## Capability-status integration

- Integrated the concurrent `e378380` heading and status work with the release-variant and permission review changes. Consumer sensor and location entries show monitoring for on-demand permission inventory and separately disclose the status of scheduled scans. MirrorLock's status is scoped to the app window flag. Physical capture behavior still requires device testing.
- BlackBox's visible status comes from a verified journal read on the dashboard worker thread. An unread or corrupt journal cannot show an active monitoring status.
- Added three capability-state regression tests. All 85 Android JVM tests passed on the combined tree. The merged development APK signature verified and its SHA-256 is `dc00fbfe3d152a60798253bb943438ffd0b613a9439bcc30b159011fe16a71ae`. Hosted checks gate upload of the debug-signed preview APK.

## December 5 instrumentation failure investigation

- On PR head `e3783809eadf3b4e665dbba6931ee82f21661718`, the reference tests and Android unit tests/lint/debug assembly passed. API 35 instrumentation failed twice: the first attempt encountered Maven Central HTTP 429 while resolving `kotlinx-coroutines-core:1.6.4`; the retry reported `INSTRUMENTATION_FAILED: Process crashed` with zero test cases completed.
- Downloaded and inspected the retry's test artifact (`15972031948`, SHA-256 `079f8bdf73a02bbad1a25bc6bf4d33b18c9d616f1f571a3189f001aaf261a121`). The failure report contains no test stack trace, so the cause remains unknown.
- The separate Android Sensor workflow passed unit tests, lint and debug assembly for `e378380`. Its preview APK hash is `e98e846cf4f269abf96f75184cbbf930abcc5b1481301a10d421fcfc000545d7`; it is debug signed and is not a release artifact. A later branch head `903957f` added permission review, release-variant checks and a refreshed preview, so the earlier artifact should not be used for the owner's test request.
- Added failure-only emulator crash-buffer capture and up to three Gradle build retries for confirmed Maven Central HTTP 429 responses. The latest `b4e98c4422e6ac7011eb375470d5587c067743ad` validation attempt also failed before instrumentation because Maven Central returned HTTP 429 while resolving CycloneDX plugin dependencies; no emulator trace was collected on that head.

## GateKeeper owner authorization

- Routed dashboard and signed evidence export through in-memory, monotonic GateKeeper leases in the non-exported Android activity. The platform credential confirmation opens a dashboard lease for up to 60 seconds. Screen-off, explicit lock, and activity destruction revoke both authorizations. Ordinary backgrounding revokes the dashboard lease. The Android document picker can use a separate one-shot export lease with the original deadline.
- This path protects Watch-Dawg actions inside its own app. Cross-app identity, system permission enforcement, and VPN authorization remain open.
- Local Android validation passed 91 JVM tests, lint, debug assembly and instrumentation APK assembly. Six new tests cover default denial, expiry, picker isolation, one-shot use, revocation and instance replacement. Hosted emulator and physical Pixel acceptance are still required. The debug-signed GateKeeper APK SHA-256 is `f258c8d41e6b38a2bfb1af881dec139fdd5fdd5c1018deab27f00990084eab32`.

## Hosted Android and distribution follow-up

- The API 35 emulator ran both instrumentation tests successfully on `903957f`. A later run of `b4e98c4` stopped before instrumentation when Maven Central returned HTTP 429 for Android build tooling dependencies. The Google-hosted Maven Central mirror returned POMs byte-for-byte identical to all four corresponding artifacts in the local Central cache. The Android settings use the mirror on hosted runners for those four exact plugin dependency versions. A full local CI-mode build passed with this narrow repository configuration, including 91 JVM tests, lint, instrumentation APK assembly, unsigned release APK and App Bundle, and SBOM generation.
- Project Unveiled's `DEPLOYMENT.md` documents cPanel Git deployment with an explicit public-file allowlist. Production hosting integration remains subject to physical acceptance, signing and authorized deployment access.

- The first post-GateKeeper emulator boot completed, but the runner split the multiline diagnostics command and failed before instrumentation. The validation workflow now passes a single shell command, preserves Gradle's exit code and captures the crash buffer before the emulator shuts down.

- On `0d47a69`, instrumentation launched but the process crashed before reporting any tests. Its captured crash-only buffer contained no stack trace. Updated the runner to clear logcat before launch and, on failure, upload all emulator log buffers plus activity and package dumps. This should distinguish an app crash from a runner/process failure on the next API 35 run.
- Corrected two escaped Kotlin interpolation markers in the retention confirmation and evidence-history display so the chosen record limit and credential state render as values.
- On `562f9aa`, all builds, lint, JVM tests, SBOM and scans passed; API 35 instrumentation again completed zero tests. Full logcat shows Android raised an ANR because `com.bobsome1.watchdawg.sensor` “failed to complete startup,” then killed it. The emulator showed 99% total CPU during the ANR window. This is a verified startup timeout, not a test assertion failure; cause is still under investigation. Added capture of `dumpsys activity lastanr` for the next run.

## Hosted GateKeeper validation passed

- All six workflows passed at `9cd44a373081eeb1b511de002e3c7b907caf24ea`, including API 35 dashboard instrumentation, Android builds, dependency scans and release SBOM generation. [Deep Sentinel run](https://github.com/bobhay75/Watch-Dawg-AI/actions/runs/47614533918).
- The [debug-signed APK and checksum](https://github.com/bobhay75/Watch-Dawg-AI/actions/runs/47614533918/artifacts/15973215524) are the test inputs for authorized Pixel 7 Pro acceptance. ZIP SHA-256: `09c26872a8531f2f95ace68a3c2e7fea42eb68d8309098908f662afab6777ae4`. Physical acceptance and release signing remain pending.

## Android identity review and dependency resolution

- The credential-gated sensor grant review now displays Android-reported UIDs and SHA-256 fingerprints for the installed packages' signing certificates. Shared UIDs and missing metadata remain visible as limits. The app does not retain these rows or use them to authorize cross-app actions.
- Corrected the Deep Sentinel README to distinguish the integrated dashboard preview from the still-unintegrated JavaScript reference policy and correlation modules.
- Added an instrumentation check against the permission inventory's entry for the installed test app. It checks the OS UID and signer fingerprint format. The 91 JVM tests, lint, and debug build passed locally. Execution of the new instrumentation check awaits hosted CI.
- On `eaf8bbc`, hosted Android validation reached the Maven Central mirror but hit HTTP 429 resolving the Maven and Jackson POM parent chains. Added the exact parent versions to the CI-only mirror filter. All six mirrored parent POMs matched the local Central cache byte for byte. The CI-mode Gradle buildscript dependency report resolved the classpath locally.
- The current-head run at `5c09db3` passed all six repository workflows, including Android unit tests, lint, release APK/AAB assembly, SBOM and source/dependency scans, both API 35 instrumentation tests, and repository regression suites. [Deep Sentinel validation](https://github.com/bobhay75/Watch-Dawg-AI/actions/runs/47615530309).
- Verified the consumer preview workflow artifact ZIP against GitHub's digest: `58f75eb855972a38e1d6ef86f35f2bdb49e071fea666df5a6008bcdfeb5ab3e3`. Its internal debug APK SHA-256 matches `SHA256SUMS`: `043659e0215103e36289a2c65d2474398d8baa7bec0bfb04a94a1328ca830271`. This is a debug-signed test build, not a production release.
- One preceding emulator run at `562f9aa` had a startup ANR under high emulator load; two nearby hosted API 35 runs passed. Treat this as an intermittent emulator startup issue, and keep physical device acceptance mandatory.

## API 35 emulator isolation

- Downloaded and examined the instrumentation diagnostics from run `47615369786`, artifact `15973840248`. Android killed the instrumented app for a process-startup ANR before reporting any tests. ActivityManager recorded 99% total guest CPU and elevated CPU pressure during the startup window.
- Selected the SDK repository's API 35 AOSP x86_64 image for hosted instrumentation. This removes Google-app boot activity from that test environment. The full test suite, diagnostics, and preview upload gates are preserved. Physical Pixel acceptance remains separate.
- The dedicated Android Sensor workflow on `a84c435` hit HTTP 429 while resolving Maven Central POM imports for JUnit BOM versions 5.14.4 and 6.1.3. Added those exact POMs to the CI-only mirror and bounded retries for confirmed 429 responses in that workflow. Other build failures still fail immediately.

## Current-head CI and preview

- All six repository workflows passed on `72a4fed64998f842b59365233cd189db236565a2`. Android Sensor validation passed after the exact Maven mirror additions and bounded 429 retries; the API 35 AOSP run completed all three instrumentation tests.
- Instrumentation report: 3 tests, 0 failures, 0 errors. It verifies Android-reported package UID and signer fingerprint formatting, locked dashboard start and secure-window flag, and encrypted retained evidence with signed export and ciphertext modification rejection.
- [Current preview run and APK artifact](https://github.com/bobhay75/Watch-Dawg-AI/actions/runs/47616212024). Verified artifact ZIP SHA-256 `5dd4ed1c3eacfec108d5a1fd20775ff5743b3e5808491ae422b663633220fd0d`; internal `app-debug.apk` SHA-256 `e04400514fd177479cefb52ee070cbfb22be553e8b342ad8baf285fe3ec90e18`, matching the packaged `SHA256SUMS`. This is debug-signed, for testing only.
- The isolated product page remains noindex and unstaged in production. No signed release, merge, deployment, or Pixel test result is claimed.

## NetGuard tunnel candidate

- Reviewed HEV Socks5 Tunnel 2.20.0 at upstream commit `75dbc1e9ace6c70d3d1b94df7c283efe1de7effc` with its pinned submodules. Built the Linux executable and shared library. The release Android AAR matched upstream SHA-256 `ae8a2e96b80b4eccccd037805a4bb4a278090c89dbcae8bc6fcb7634e9a255b9`; inspected its four ABIs and JNI start, stop, state, and statistics signatures.
- Ran the new Linux socket-pair SOCKS fixture. Synthetic IPv4 and IPv6 UDP packets returned with matching endpoints and the native worker stopped and joined. No system route or Android VPN was created. Android consent, tunnel readiness, teardown on revoke, TCP, DNS and leak checks remain open.
- Use the fixture to validate a dedicated Android test app and scoped routes on the emulator. Android API 29+ provides `ConnectivityManager.getConnectionOwnerUid` to the active VPN for TCP/UDP tuples; actual active-VPN attribution still needs instrumentation against the packet tuples emitted by a VpnService.

## NetGuard packet metadata groundwork

- Added a bounded IPv4/IPv6 parser for TCP/UDP flow metadata, IPv4 options, IPv6 extension headers and fragmentation. It returns addresses, protocol, ports and lengths only; packet payload is neither returned nor retained. It rejects truncated/inconsistent packets, caps extension-chain traversal, and does not support IPv6 jumbograms.
- Added unit cases for IPv4 TCP/UDP, first and non-initial fragments, IPv6 hop-by-hop and fragment headers, malformed lengths, and truncated input. Android unit compilation/tests passed at `6098706`; a later parser addition marking IPv6 atomic Fragment headers awaits CI.
- This parser is not a forwarding engine or active firewall. NetGuard remains Unsupported until a complete VpnService path, OS owner attribution, policy enforcement, flow termination, leak/failure behavior and network tests pass.

## Android tunnel instrumentation fixture

- Added a separate API 29+ Android test application. The verified HEV AAR is a dependency of its instrumentation APK only. It is absent from both the Watch-Dawg Sensor APK and the fixture's target APK. This preserves Watch-Dawg Sensor's API 26 minimum.
- The instrumentation test sends synthetic IPv4 and IPv6 UDP packets over a socket pair through the Android native engine and a loopback-only SOCKS fixture. It verifies the returned endpoints and payload and stops the worker. It creates no VPN or routes.
- Local fixture debug assembly, instrumentation APK assembly, and lint passed. Archive inspection found all four HEV ABIs in the instrumentation APK. The hosted API 35 emulator run will validate native loading and the packet round trip.

- The first hosted fixture run passed the three dashboard tests and failed to load HEV in the separate fixture process with `UnsatisfiedLinkError`. Moved the AAR from the instrumentation APK to the fixture target APK so the target classloader has access to its native libraries. Watch-Dawg Sensor still excludes the AAR.
- The corrected API 35 run `47618117438` passed all three dashboard instrumentation cases and the new native tunnel fixture: 4 tests, 0 failures/errors. The fixture exercised synthetic IPv4 and IPv6 UDP packets through HEV and a loopback SOCKS relay; it did not create a VpnService interface, route device traffic, test TCP/DNS or establish leakage/fail-closed behavior. All six repository workflows completed successfully at commit `d4c023e`.

## Next action

The API 35 fixture verifies active-VpnService UID attribution, explicit VPN teardown, native tunnel IPv4/IPv6 UDP, synthetic DNS and dual-stack TCP. Worker-process death passed at `58c472d`. A first Settings-revocation run at `c436df4` failed before reaching Settings because the follow-up worker's first IPv4 attribution probe timed out. Commit `8d3e5ba` added bounded retries after VPN route activation; API 35 run `47623133365` passed both the worker-death and Settings-disconnect paths, and all six workflows passed. Next, test VPN failure, network transitions and leakage boundaries before integrating policy with an enforcement path. NetGuard remains Unsupported. Pixel 7 Pro acceptance, Managed enforcement, production signing and distribution remain open.

## Release gates not yet passed

- Complete production Android application and verified accessibility compatibility; the current integrated dashboard is a preview.
- Authenticated OS/owner signals, monotonic lease expiry, reboot recovery, and owner-controlled recovery.
- Native VPN implementation and IPv4/IPv6, DNS, flow teardown, failure, network transition, and leak tests.
- Encrypted, tamper-evident event storage with Keystore keys, retention, export, integrity verification, and redaction tests.
- Consumer/Managed/Hardened capability truthfulness and independently verified enforcement.
- Android unit, integration, instrumentation, static analysis, dependency, secrets, and supply-chain checks.
- Physical Pixel 7 Pro, emergency-call, accessibility, battery/performance, and rollback acceptance.
- Reproducible signed APK and App Bundle, checksums, SBOM, release notes, source tag, and installation/recovery guidance.
- Isolated staging for `bobsome1.com`, accurate product/support/privacy pages, production-download verification, and rollback readiness.
- Review, required CI checks, PR integration, authorized merge, version tag, release publication, final manifest verification.

## NetGuard default-deny policy core

- Added a deterministic policy engine for exact OS-reported package identity (UID, package name, signer SHA-256) and exact IPv4/IPv6 destination, protocol and port rules. Unattributed, malformed, non-TCP/UDP, unapproved, locked, background-disallowed and VPN-not-ready decisions deny by default.
- Added owner-authenticated, device-unlocked, foreground-app, VPN-ready temporary authorization leases with monotonic expiration capped at five minutes by default and fifteen minutes maximum. Lock, leaving foreground, rule replacement and explicit revocation remove leases. This engine accepts caller-supplied context and is not yet connected to authenticated Android UI state or packet forwarding.
- Added regression tests for default-deny, identity/destination matching, background policy, authorization requirements, foreground revocation, expiration, explicit revocation, malformed input and fragments. IPv6 Fragment headers, including atomic fragments, are now surfaced so non-reassembling policy can reject them.
- Hosted validation and local Gradle test execution are pending. This code does not observe Android network traffic or prove app attribution. NetGuard remains Unsupported.

## NetGuard Android flow attribution

- Added an Android-backed resolver for `ConnectivityManager.getConnectionOwnerUid` (API 29+) using the original packet's local/remote tuple. It resolves the returned UID to exactly one installed package and one current signer fingerprint using PackageManager; unknown owners, shared UIDs, signer ambiguity, unsupported protocols, fragments, older Android versions and lookup errors fail closed.
- Added unit tests for IPv4 TCP and IPv6 UDP tuple ordering, unsupported inputs, absent/ambiguous ownership, UID mismatch and system lookup errors. They use an injected identity source and do not prove Android returns owners for flows on an active VPN.
- Hosted Android unit validation at `ab0209f` reported 107 passing tests and one failure: the JVM Android stub returned zero for `OsConstants.IPPROTO_TCP`, so a test expected the protocol number but received zero. The resolver now uses the packet's already-validated protocol number (TCP 6 or UDP 17), and the parser explicitly checks the IP address string is non-null. Rerun is pending.
- On the rerun at `add38d9`, the JVM test suite passed but lint rejected the API 29 owner lookup in a min-26 app. Added a `Build.VERSION.SDK_INT` guard and an API 29 annotation around the call. Full CI rerun is pending.
- Active-VpnService instrumentation and OS-generated tuple matching remain open. The resolver is not yet wired to the native tunnel or policy engine. NetGuard remains Unsupported.

## Android VPN consent and scoped routing fixture

- Added an emulator-only VPN activity and service to the opt-in, separate fixture app. Android presents the system consent dialog. The fixture routes only its own app traffic to two reserved host addresses, one per IP family, and closes the TUN interface on stop or revocation.
- Added an instrumentation case for cancellation, approval, IPv4 and IPv6 UDP delivery to the TUN descriptor, and teardown. The fixture never forwards these probes. Local fixture app assembly, instrumentation assembly, lint and diff validation passed.
- The preceding native Android socket-pair fixture passed alongside three dashboard instrumentation tests on API 35 at `ec183e7` (run 47618071059). All 103 local JVM tests and six hosted workflows passed at that commit.
- Next action is to inspect the hosted API 35 result for the new platform VPN fixture and fix any failures before adding active VPN UID verification. This fixture does not enable NetGuard in Watch-Dawg Sensor.
- Hosted API 35 run 47618988345 at `4f8757e` passed the reference tests, dashboard instrumentation and native socket-pair test. The new VPN test passed the consent cancellation and approval steps but failed on the first TUN packet length assertion (76 bytes, expected 48 for the IPv4 UDP probe). The test now reads until it finds the expected IP version, UDP protocol, destination and port, with a five-second deadline, then verifies exact length and fixture bytes. Hosted retest is required for dual-stack capture and teardown. Local Watch-Dawg Sensor validation at `4f8757e` passed all 109 JVM tests, lint and debug assembly.
- Added an OS flow-owner assertion to the emulator fixture: while the test UDP socket remains open and its packet is captured from the active VPN interface, query `ConnectivityManager.getConnectionOwnerUid` with that packet's local/remote tuple and compare the UID to the app process UID for both address families. This validates Android's attribution handoff, not production policy enforcement. Hosted result is pending.
- Hosted API 35 run 47619452846 at `37f9321` passed cancellation, approval and both reserved UDP route checks, then failed to observe VPN shutdown within seven seconds. Device logs confirm Android registered the two scoped routes and kept the VPN network after the stop button called `stopService`. The fixture now sends an explicit stop action that closes the TUN descriptor before stopping the service. Verify teardown in hosted CI before extending the fixture. The backend integration job in run 47619452902 initially failed to download Trivy (HTTP 403) and passed when retried.
- Hosted API 35 run 47620037891 at `c0ce236044254a0464f08b75f5e80a562a46a040` passed all five instrumentation cases. The platform fixture passed cancellation, approval, IPv4 and IPv6 TUN capture, Android UID lookup for both live UDP tuples, and explicit teardown. The separate native socket-pair fixture and three dashboard cases passed. All checks shown on PR #38 passed at the same revision, including the backend scan, operations recovery and Android release dependency inventory.
- The service-side attribution refactor reports only UID and tuple metadata to the test Activity; it does not forward or broadcast packet payloads. At `7b3a539`, all six workflows passed, including API 35 instrumentation with 5 passing cases: three dashboard/evidence cases plus VPN consent, dual-stack Android owner attribution, teardown, native IPv4/IPv6 UDP, synthetic DNS and dual-stack TCP fixture coverage. These remain isolated test fixtures and do not enable NetGuard in the Consumer app.
- Next action is to test process death, explicit revoke, VPN failure, network transitions and leakage boundaries, then build and validate the actual product enforcement path. NetGuard remains Unsupported until the product path has independently verified default-deny behavior. Pixel 7 Pro acceptance, Managed enforcement, production signing and distribution remain open.

## NetGuard DNS transport fixture

- Extended the native Android socket-pair test with an IPv4 UDP query for `fixture.invalid` on port 53 and a distinct synthetic NXDOMAIN response. The only SOCKS relay is loopback and it answers from the local fixture. The test verifies the destination and the full synthetic response. It does not contact a DNS server or exercise Android resolver routing and DNS policy enforcement.
- The instrumentation APK assembled and fixture lint passed locally. A separate Linux native smoke invocation passed synthetic UDP DNS round trips over IPv4 and IPv6 with the pinned worker. Hosted Android execution is pending. Next, verify this Android run, then add TCP forwarding coverage and exercise production-boundary leak and revocation behavior.
- Extended the Linux native smoke runner with synthetic IPv4 and IPv6 TCP handshakes and bidirectional data over loopback SOCKS CONNECT. The first run exposed an assumption about packet order when finishing IPv4 while starting IPv6. The fixture now selects TCP segments by family, endpoints and ports. The pinned Linux worker passed the two TCP and two UDP round trips and stopped cleanly. Android TCP forwarding, policy enforcement and real network transitions remain unverified.
- Extended the separate Android native socket-pair fixture with IPv4 and IPv6 TCP handshakes and synthetic request/reply streams through a loopback SOCKS CONNECT endpoint. The Android fixture instrumentation APK assembled and lint passed. Hosted Android validation of the new TCP case remains pending.
- API 35 run 47620902797 at `ec13b45` ran 5 instrumentation cases and failed the platform VPN tuple assertion and UDP packet-size assertion. The owner-UID lookup returned the app UID and both ports, but the test assumed the TUN interface address must be the original socket source. The UDP test also consumed an unrelated queued packet before its matching reply. The next change checks address-family consistency and matches the full flow tuple before asserting exact payload bytes. TCP cases were not reached. Android Sensor unit tests passed 109/109, lint/build passed, and the reference suites passed.
- Hosted API 35 run 47620549559 at `2283bd6` passed all five instrumentation cases, including the native UDP DNS exchange. The pinned Linux TCP and UDP smoke test passed five additional runs.
- The branch moved packet reads and attribution into the fixture service in `ec13b45`. The service reader now waits for readiness on Android's nonblocking TUN descriptor and checks shutdown on bounded poll intervals. Fixture app assembly, instrumentation assembly and lint passed for this change. Hosted validation is pending for the combined service reader and native TCP changes.
- Hosted API 35 run 47620822935 at `37dca62` passed all five instrumentation cases, including IPv4 and IPv6 native TCP forwarding. Run 47620902797 at `ec13b45` found two fixture failures: the new service attribution assertion expected an IPv4 source for both families, and the native UDP check observed a packet with a different length before the expected reply. The tests now compare the source address for the corresponding family and match UDP replies by protocol, family, addresses and ports before validating the exact reply bytes. Retest the combined fixes in hosted CI.
- Hosted API 35 run `47621553646` at `7b3a539` passed all five instrumentation cases with 0 failures/errors. The complete instrumented report confirms the active VPN service's UDP owner UID test and teardown, the native tunnel's IPv4/IPv6 UDP + DNS + TCP round trips, and all three dashboard/evidence tests. All six repository workflows passed. The Consumer preview is debug-signed and is not a production release.

## NetGuard numeric destination policy

- Canonicalized IPv6 destination literals consistently across packet metadata, static rules and temporary leases. Strict numeric parsing rejects hostnames, abbreviated IPv4, malformed IPv6 compression and invalid octets without invoking a network resolver. Regression coverage includes shortened, expanded and mixed IPv6 notation and invalid inputs.
- All 111 Android JVM tests and debug lint passed locally. This is in-process policy validation. Hosted checks and real forwarding enforcement remain separate release gates.
- Hosted validation at `dd4ea45357a0bf5ce9c7b8cd509612a75661070a` passed the API 35 suite with all five instrumentation cases, release-variant builds, the SBOM and source/dependency scans (run 47621723305). The separate Android Sensor job initially exhausted its Maven Central HTTP 429 retries during dependency resolution and passed when rerun (run 47621723358). At `58c472d`, all six workflows passed and API 35 instrumentation confirmed Android removed the dedicated VPN worker's network after process death. The API 35 run at `8d3e5ba` then passed Settings revocation plus worker cleanup; its instrumentation report had two fixture tests, 0 failures/errors, and all six repository workflows passed. VPN failure, network transitions and leakage checks remain open.

## VPN worker process death

- Extended the isolated API 35 fixture with a second private VPN service running in a dedicated emulator-only process. The test uses the existing Android VPN consent, verifies the worker's live IPv4 and IPv6 UDP attribution, then kills only that worker without calling its teardown method. Instrumentation remains in the primary process to check Android removes the VPN network.
- This exercises platform cleanup for two reserved fixture routes. It does not establish production lockdown, route leak prevention or product process-death recovery. API 35 run `47622461499` at `58c472d` passed the worker-death check and all five dashboard/VPN/tunnel instrumentation cases; all six repository workflows passed. The new Settings disconnect test is pending hosted validation.
- Added an emulator test of Android-initiated VPN revocation through the system VPN settings. The test selects only the fixture's label, disconnects it, and checks that Android calls the service's revocation callback and removes the network. This exercises the Settings disconnect path. It does not exercise always-on or lockdown modes.
- Local fixture assembly, instrumentation APK assembly and lint passed for both lifecycle changes. Hosted execution is required for the worker termination and the Settings interaction.
- The first hosted run, `47622628233` at `c436df4`, failed before reaching Settings revocation: the separate VPN worker established its API 35 network, but its first reserved IPv4 UDP owner-attribution broadcast was not observed within five seconds. Commit `8d3e5ba` added bounded retries after the VPN route became active. The rerun passed both worker death and Android Settings disconnect. The exact reason for the first timeout is not established; the repeated probe makes the fixture tolerate delayed route readiness.
- Hosted API 35 run 47623133365 at `8d3e5ba5f027504dd9c641dc1df9074c914eba05` passed all five instrumentation cases, including worker death and Android Settings revocation. The emulator log records worker SIGKILL, destruction of its VPN network, and later destruction of the restarted VPN after Settings disconnected it. The test confirmed `VpnService.onRevoke` and closure of the descriptor. This stays within the isolated fixture and leaves Consumer NetGuard unsupported.
- Added preview privacy disclosures and owner recovery guidance and linked them from the noindex product preview. Local link/noindex validation and the reference tests passed. No hosting changes were made.
- Next action is to add a controlled unreachable-worker/VPN conflict and route leakage fixture, then wire trusted Android flow metadata and policy decisions into a forwarding path. Physical Pixel 7 Pro validation remains pending.

## Native tunnel proxy-denial fixture

- Added synthetic IPv4 and IPv6 TCP flows rejected by the loopback SOCKS endpoint. The fixture verifies that the tunneled flow closes without a reply body and that the rejecting relay receives no application bytes after denial. Normal IPv4/IPv6 TCP and UDP samples still run before the denial cases. Linux execution against the pinned worker passed five consecutive runs.
- A SOCKS refusal may close its control socket with EOF or TCP reset. The fixture accepts either outcome and fails on delivered data or timeout. This tests native transport handling only. System VPN conflicts, unreachable transport, alternate-path leakage, lockdown and production forwarding remain open.
- Local Android instrumentation assembly and fixture lint passed. Next action is to inspect the hosted API 35 denial cases, then test unreachable transport and leakage independently.
- Added a separate Android test with a bound loopback TCP port and no listener. A preflight connection verifies the port is unreachable. The native fixture then checks that IPv4 and IPv6 flows close without a reply body and the worker stops. A matching local Linux smoke run passed both cases. This does not test an unreachable remote host or Android route failure.

## VPN fixture routing boundary

- Added an API 35 assertion that the isolated VPN fixture exposes its intended reserved IPv4 `/32` and IPv6 `/128` routes and does not install either IP family's default route. This protects the emulator fixture from capturing general device traffic while its lifecycle and attribution tests run.
- This is a test-harness boundary check only. It does not validate Consumer product routing, VPN failure behavior, transition handling or leak prevention. The product's NetGuard state remains Unsupported.
- At `beaa305`, all six repository workflows completed successfully, including API 35 instrumentation, Android release-variant builds, SBOM generation, and dependency/source scans. That run predates this route-boundary assertion and the native tunnel negative tests.
- Local `node --test deep-sentinel/*.test.mjs` passed 18/18, and `npm test` passed 58/58 plus the Watch-Dawg test script. The route assertion was verified in hosted API 35 instrumentation.
- Hosted API 35 run `47623824633` passed the native proxy-denial case. Run `47623941567` passed all six instrumentation tests, including the separate no-listener test. Run `47624030864` also passed with the scoped VPN route assertions enabled.
- Next: assess a controlled second-VPN conflict, test network transitions and leakage at the product boundary, and build the product forwarding path with OS-owned flow attribution before claiming any enforcement.

## NetGuard lease handling during VPN failure

- When the policy engine evaluates a packet and its VPN readiness input is false, it now discards all temporary leases before returning `VPN_NOT_READY`. A regression test confirms that restoring readiness does not reactivate the former exception. All 112 local Android JVM tests and lint passed using the staged Android SDK and Gradle tools.
- The product still needs a trusted operating-system readiness callback that revokes leases at the time of a VPN failure, including intervals without packets. This change is in the policy core and does not terminate live flows or provide rollout evidence.
- Hosted validation at `34f3d4222fef364279394034d7955510ff973451` passed all PR checks. API 35 run `47624328838` includes the dashboard, lifecycle, scoped routes and both native failure cases. No physical-device, lockdown, or product egress verification was performed.

## Second-VPN consent fixture

- Added a separately installed `competitor` build of the isolated fixture. It uses a distinct Android package, the same two reserved routes, its own app allowlist, and an emulator-only test activity. The normal Watch-Dawg Sensor APK does not include the peer.
- The lifecycle case tests that canceling the second package's Android VPN consent preserves the original network. It then approves the second package, checks Android revokes and removes the original VPN, and stops the peer. The hosted script installs the peer before launching instrumentation.
- Next action is to inspect hosted API 35 evidence for the consent transitions. This fixture does not exercise an existing lockdown or managed VPN, and does not enable Consumer NetGuard.
- Local competitor APK assembly, instrumentation APK assembly, and lint for both variants passed. APK inspection confirmed the distinct competitor package. Hosted execution is required before claiming the replacement flow works.
- The first hosted run, 47624975809 at `280ad40`, stopped during Gradle plugin dependency resolution because Maven Central returned HTTP 429. The emulator and VPN replacement case did not run. The CI-only Central mirror now includes the 26 exact coordinates reported by the failed job. All 26 mirrored POMs were retrieved and parsed locally. Dependency versions and release gates are unchanged.
- Hosted API 35 runs 47625244360 and 47625335344 passed after the mirror update. The lifecycle case verified the original VPN survived peer consent cancellation, then received revocation and lost its network when the peer was approved. The peer connected and stopped. Emulator logs confirm the switch to the distinct competitor package. All six instrumentation cases and all PR checks passed at `c94af0405fd9b52e1f787c6b0d650acdeb676de3`.
- Next action is to test a controlled network transition and observe egress with a dedicated local endpoint. Raw platform replacement behavior does not establish product conflict policy, lockdown protection or leakage prevention. Production NetGuard integration and authorized Pixel 7 Pro testing remain open.

## Isolated IPv4 egress observation

- Added a UDP observer on the emulator host's loopback interface. The Android fixture sends synthetic IPv4 controls to the emulator's host alias before and after the VPN, then adds just that alias as a host route during the protected probe. The TUN reader must observe the protected tuple without forwarding it. The CI host fails if the protected probe arrives or either direct-path control is missing.
- The host observer passed a local smoke test for all three probe markers. Hosted device validation is required to prove routing to the TUN interface and absence at the observer. This tests one IPv4 UDP destination owned by the runner. IPv6 egress, device-wide leak protection, transport switching and production NetGuard remain open.
- Local fixture APK assembly, instrumentation APK assembly, lint, and runner shell syntax checks passed. Next action is to inspect the API 35 egress observation result.
- Hosted API 35 run 47626090319 at `588614074bd02752f1bf5559d105cdb2c468899b` passed all six instrumentation cases. The host saw both direct controls and no protected packet, and the device observed the protected tuple on the fixture TUN.
- Extended the protected-probe case to cycle Wi-Fi on the disposable emulator. It waits for Android to remove and restore its actual Wi-Fi network, verifies that the scoped VPN stays active, and sends fresh protected probes in both states. A finally block restores Wi-Fi. Hosted validation is pending. This exercises one fixture-owned IPv4 route and says nothing about production handover or IPv6 egress.
- The Wi-Fi case compiled and passed local instrumentation APK assembly and fixture lint. Next action is to inspect the hosted network transition and host egress result.
- Hosted API 35 run 47626653620 at `28d1530231973a13374f7c6b94ccfe76d8406c30` passed all six instrumentation cases and all PR checks. Emulator logs confirm Android installed the host-alias route, removed and restored Wi-Fi, and later removed the fixture VPN. The device observed each protected probe on TUN and the host received only the direct controls. Scope is a single IPv4 UDP destination and three observed Wi-Fi states on the emulator.
- Next action is to integrate enforcement using OS-owned flow attribution before enabling any product route, with concurrent flow termination and protected outbound sockets. A dual-stack controlled endpoint and authorized Pixel 7 Pro remain required for release acceptance.

## Android-attributed packet authorization

- Added a packet decision path that accepts a TUN read buffer and byte count, validates complete TCP/UDP headers on plain IPv4 or IPv6, resolves the socket owner through Android, and applies the existing exact-identity policy. It rechecks device lock and VPN readiness after the Android lookup. The stricter path denies fragmented traffic, IPv4 options and IPv6 extension headers; the existing metadata-only parser continues to support observations of those headers.
- Added a debug-only emulator probe service to the Android Sensor build. Its scoped routes point at reserved fixture hosts, and the service discards every packet after evaluation. Its instrumentation case drives real Android VPN consent and checks allowed and denied UDP destinations for IPv4 and IPv6 using the installed application's UID and signing identity.
- No production VPN route, outbound transport, or enforcement UI is enabled. Next action is to verify the Android-attributed debug path and release manifest, then integrate protected outbound transport with per-flow revocation.
- Local validation passed all 115 JVM tests, debug lint and instrumentation APK assembly. Merged-manifest inspection shows the probe service in debug only. Hosted Android attribution and packet-policy verification is pending.
- Local unsigned release APK assembly passed. APK inspection confirmed that the debug VPN probe, its VPN binding, and its special-use foreground service permission are absent. Added a CI release-APK check that fails if the debug probe service reaches a release artifact.
- Hosted API 35 run 47627715841 passed the debug probe and existing fixture cases. The follow-up release-manifest step in run 47627776559 initially passed an unintended literal argument to the APK inspector, so it stopped before scanning the APK. Corrected the command and executed the exact YAML step locally against the unsigned release APK. Hosted rerun is pending.
- The policy and Android socket-owner lookup now share a numeric-only IP parser. Malformed literals and hostname-like input are rejected before OS attribution, without invoking DNS. All 116 local JVM tests and debug lint passed, including attribution rejection for an abbreviated IPv4 address and an IPv6-looking hostname.
- Hosted API 35 run 47628501239 at `92c705da142d01ab05f6823590dbd38c3102e120` passed all seven instrumentation cases and all PR checks. The Android debug probe validated IPv4/IPv6 allow and deny decisions through the OS owner resolver and policy. Release manifest exclusion, the standalone transport failure cases, and the fixture egress controls passed.
- Next action is to connect an explicitly authorized test flow to a protected outbound socket and establish per-flow revocation before enabling a production route. Physical Pixel 7 Pro acceptance and production signing remain pending.

## Protected outbound relay probe

- Extended the emulator-only debug service with a one-way relay for fixed synthetic IPv4 UDP markers to the host loopback observer. Before opening the socket it applies the Android-owner policy and requires `VpnService.protect` to succeed. The relay binds to the first approved source tuple and retains no payloads. The release variant still excludes the debug service.
- The revocation command removes the relay rule and closes its socket under the same lock used for sending. The instrumentation test keeps its original client socket, verifies that a new packet on the same tuple receives a default-deny decision, and checks that an unrelated decision-only rule still works. The host independently requires the authorized marker and rejects any post-revocation marker.
- The host observer smoke test recognized both new marker types and shell syntax validation passed. Next action is to validate the combined Android/host probe on API 35. This is one-way fixture UDP. Bidirectional IPv4/IPv6 forwarding, DNS controls, concurrent production flow removal and the Pixel 7 Pro release gates remain open.
- Local validation passed the Android JVM suite, debug lint and instrumentation APK assembly for the relay. The next gate is the shared host observer and Android API 35 test.
- Added the return path for the same fixed IPv4 UDP fixture. The connected protected socket accepts the observer's distinct reply, then checks that the VPN, socket, and authorization are still current. The probe builds a return packet with reversed addresses and ports and valid IPv4 and UDP checksums. The original VPN-bound client must receive the expected reply before revocation. The host observer's request/reply smoke test passed. This is still a debug-only test path.
- The bidirectional change passed local JVM tests, instrumentation APK assembly and debug lint. The next action is to check hosted API 35 delivery and revocation from both the device report and host observer.
- Hosted API 35 run 47629288811 passed the one-way protected relay and host-side revocation checks. Run 47629479560 at `5c5887b16fdb839ce57e12cbecdb746fadb8c905` passed the round-trip test, all seven instrumentation cases, release exclusion and all PR checks. The client received the synthetic reply through TUN before revocation, then the same bound socket produced a default-deny decision. The host reported the authorized probe and no post-revocation probe.
- Next action is to move beyond the single debug transport tuple by validating expiry and simultaneous flows, then extend transport to the remaining protocol/address families and validate independent leak boundaries. Consumer NetGuard remains unsupported. No signed release or physical Pixel 7 Pro result exists.

## Live expiry of the protected relay socket

- Extended the emulator-only IPv4 UDP relay to reopen the same client tuple under a four-second temporary policy lease after explicit revocation. The test supplies the synthetic authentication result in the debug-only service. Android supplies the foreground process state, device-lock state, VPN readiness, and socket owner.
- The relay checks for expiration even when idle, closes the socket after the engine drops the lease, and continues denying packets on that tuple. The test waits without sending traffic until closure, then retries the same bound client socket. The host observer requires the leased probe and rejects any probe sent after expiry. Local host-observer and shell syntax checks passed.
- Next action is hosted API 35 execution and comparison of the device and host evidence. This exercises one debug relay socket. Concurrent flow revocation, bidirectional production transport, and physical Pixel 7 Pro acceptance remain open.
- Local Android JVM tests, instrumentation APK assembly and debug lint passed for the lease-expiry fixture.
- Added two simultaneous debug UDP flow tuples under the same test lease. The relay keeps a bounded two-socket map keyed by the original source address and port. The device alternates between the two live flows, then asserts both are denied after idle expiry. The host requires distinct source ports for the leased markers and fails on either post-expiry marker. The local host observer verified distinct source-port tracking.
- Local JVM tests, instrumentation APK assembly and debug lint passed with the two-socket fixture. This covers overlapping flows with a shared destination lease, while independent per-flow authorization and production flow-table resource management remain separate gates.
- Hosted API 35 run 47630304386 passed the idle-expiry case for a single protected socket. Run 47630499759 at `d87697123cc8e7cceee5b404d46c7fdb608cca38` passed all seven instrumentation cases and all six repository workflows. The host confirmed two separate protected sockets and no packets after expiry. Local Node regression passed all 58 tests and the Watch-Dawg test script when run with loopback networking enabled.
- Next action is to validate independently revocable production flow identities and bounded transport resource handling before expanding to production IPv4/IPv6 and TCP/DNS. Physical Pixel 7 Pro acceptance and production signing remain pending.

## Independent revocation of debug UDP flows

- Extended the policy core with optional exact local-address and source-port scopes on temporary grants. A scoped grant is bound to an app and destination as before. Scoped and destination-wide leases cannot coexist for the same app/destination, and a scoped grant is rejected if a static rule would continue to authorize it after revocation.
- The emulator probe creates two independently scoped grants for the test clients. It revokes the peer's exact grant and closes only its socket. The other client must still exchange a distinct reply on its original protected socket and later lose authorization on expiry. The host requires the surviving probe on the original source port and rejects revoked or expired probes.
- Local loopback observer validation confirmed the surviving socket check. The owner authorization input remains synthesized by the same-app debug test. This scope does not verify production authorization UI or arbitrary external forwarding.
- Local Android validation passed all 118 JVM tests, debug lint and instrumentation APK assembly. Added regression coverage for exact local-address matching, independently revoked grants, monotonic expiration and overlapping grants. Next action is to verify selective revocation and continuing traffic in hosted API 35 CI.
- Bounded the temporary policy grant table at 128 active grants. It rejects new grants at capacity without evicting current flows and allows an exact grant to be renewed in place. A regression exercises capacity, exact renewal, and slot reuse after monotonic expiry.
- Local JVM validation passed all 119 tests and lint after applying the cap.
- Hosted API 35 run 47631406786 passed selective revocation and confirmed the surviving flow used its original protected socket. Run 47631545825 at `9343f433b3b0b8b1d7b66cd55d76204cf1ae0fbb` passed all seven instrumentation cases and all PR checks with the cap in place. No production forwarding was enabled.
- Next action is to extend the protected transport beyond the fixed synthetic IPv4 UDP destination and validate protocol coverage, DNS, resource cleanup, and egress under real policy. Pixel 7 Pro acceptance, owner-authorized signing, merge, and distribution remain pending.

## Protected IPv6 UDP loopback relay

- Extended the debug VPN with a reserved IPv6 host route for fixed fixture messages. The test uses an IPv6 observer bound to `::1` inside the emulator. The service checks Android attribution and policy, protects the IPv6 socket, and builds a checksummed IPv6 UDP reply for the TUN client. The device checks that the loopback observer sees IPv6, that the original client receives the reply, and that the revoked probe does not reach the observer.
- The existing IPv4 host-observer test remains separate and continues checking independent revocation and expiry. These changes do not test IPv6 egress through physical Wi-Fi or cellular, nor do they enable forwarding in the release APK. Next action is hosted API 35 verification of the IPv6 path.
- Local Android JVM tests, instrumentation APK assembly and lint passed for the IPv6 extension.

## Exact-question DNS policy in the IPv6 fixture

- Added a bounded UDP DNS query policy for exact configured names and single uncompressed IN A/AAAA questions. It rejects malformed input, response flags, extra questions or records, unsupported types, compressed names and unexpected trailing bytes. No resolver lookup is used to make the decision.
- The debug test sends an allowed fixture AAAA question to a reserved IPv6 TUN address on UDP port 53. The protected socket carries only the fixed test bytes to the emulator IPv6 loopback observer. That observer answers with a synthetic NXDOMAIN reply. The test also checks that another name is rejected before forwarding and that the same allowed name is denied after revoking the relay.
- Next action is hosted API 35 validation of the DNS and IPv6 checks. This is an explicitly scoped UDP fixture. It does not implement production resolver interception, Android Private DNS, DoH, DoT, TCP DNS, or policy enforcement across all apps.
- Local debug lint and instrumentation APK assembly passed. All 121 Android JVM tests passed, including the DNS parser regressions.
- Hosted API 35 run 47632284669 passed the plain IPv6 protected UDP loopback round trip and revocation checks. Run 47632533885 at `7d899af48490c5698664cbff19c9481a3beb2c38` passed all seven instrumentation cases and all PR checks. Its DNS case returned the expected synthetic IPv6 NXDOMAIN response for the allowed question, denied the unapproved name before forwarding, and denied the allowed question after revocation. The unsigned release APK still excludes the debug relay.
- Next action is to validate protected TCP transport and production-boundary handling without relaying traffic outside the controlled fixture. Android resolver routing, arbitrary DNS policy enforcement, physical Pixel 7 Pro acceptance and signing remain pending.

## Protected TCP on the active Android VPN fixture

- Added a fixture-only IPv4 TCP path from Android's actual TUN interface into the checksum-pinned native tunnel. The packet pump admits one exact tuple for a reserved address and port after verifying the UID with Android's active VPN owner lookup. The native tunnel connects to a loopback SOCKS listener that accepts only that fixture destination. The listener uses `VpnService.protect` before connecting to a separate loopback TCP observer and transfers only known test messages.
- The instrumentation case checks the request/reply round trip from an Android VPN-bound socket, rejects the adjacent unapproved port, stops the VPN while the allowed client is still open, and requires EOF at the protected endpoint and shutdown of the native worker. The fixture has no production route, external proxy service or general-purpose payload forwarding.
- Next action is to verify local fixture build and hosted API 35 TCP behavior. Product TCP policy integration, concurrent TCP flow revocation, IPv6 TCP egress, and Pixel 7 Pro acceptance remain open.
- Local fixture APK assembly, instrumentation APK assembly and fixture lint passed. Hosted Android execution is pending.
- Added explicit TCP fixture revocation while the scoped Android VPN remains active. The action disables both packet-pump directions and closes the established SOCKS control and protected TCP sockets. The loopback observer must see EOF before the instrumented client stops the VPN. The test separately checks native worker shutdown during teardown.
- Local fixture assembly, instrumentation assembly and lint passed with the TCP revocation case.
- Extended the protected TCP fixture to IPv6 with separate reserved-route and loopback addresses. The test verifies the observer's actual address family, rejects the adjacent port, observes stream closure on revocation while the VPN remains active, and waits for native teardown before the next case. IPv6 extension headers and fragmented frames are outside this fixture.
- Local fixture app and instrumentation APK assembly and fixture lint passed for the dual-stack TCP test. Hosted execution is required for the IPv6 case and combined revocation lifecycle.
- Hosted API 35 run 47633319518 at `28b51d0` reached the authorized TCP relay but failed when `VpnService.protect(Socket)` returned false before the upstream socket had been explicitly bound. The client received a reset. The fixture now binds an ephemeral loopback port to materialize the socket, then requires protection before connecting or sending bytes. Hosted verification is pending.
- Local assembly and lint passed after moving the bind ahead of the protection check. Next action is the hosted dual-stack TCP round trip and revocation.
- Hosted run 47633995887 at `7166ad6` stopped before emulator execution because Maven Central returned HTTP 429 for plugin dependencies and parent POMs. Replaced the partial CI-only allowlist with the existing official Central mirror as the CI plugin repository fallback after Google's Android repository. Locally verified that the mirror served valid POMs for all 31 Central paths reported in the failing log. Dependency pins and validation gates were preserved.
- Hosted API 35 run 47634346015 at `308ae73d173c49a005e35d426ee3b4811818eee4` passed all seven instrumentation cases and all PR checks. The fixture completed real IPv4 and IPv6 TCP request/reply exchanges through Android TUN, native TCP handling, and a protected socket. It refused the adjacent port, observed endpoint EOF on explicit revocation with the VPN still active, and verified native worker shutdown. The separate Linux native smoke test also passed both families and worker teardown.
- Next action is to integrate the validated transport and Android-owned flow authorization into a production service with bounded flow lifecycle and release-disabled capability reporting until verified. Consumer NetGuard remains unsupported. Production TCP/DNS enforcement, physical Pixel 7 Pro acceptance, signing, merge, and public distribution remain open.

## Bounded NetGuard flow ownership and cleanup

- The packet gate now supplies a verified complete flow key only after policy admits a packet. The key includes Android's app UID, package and signer identity, local address and port, and remote address, protocol and port. A parsed but denied tuple can retire its old sockets and cannot create or reuse one.
- Added a bounded transport table for protected handles, monotonic idle cleanup, and retirement if Android reattributes a tuple to a different app identity. The debug UDP relay uses this table and rechecks the same flow before sending or writing a reply under its revocation lock. Idle polling closes protected handles and clears temporary grants when VPN readiness or device unlock state is lost.
- Local regression cases cover capacity, idle cleanup, signer changes, and a backward clock. Next action is local build validation, then hosted API 35 regression of the existing IPv4/IPv6 synthetic relay and revocation cases. This work does not enable the relay in the release app.
- All 124 local Android JVM tests, debug lint, and instrumentation APK assembly passed with the bounded flow table. Hosted emulator validation remains pending.
- Moved UDP reply encoding into the reusable NetGuard code and wired the debug relay to it. Reply addresses and ports come from the authorized full tuple. The encoder enforces the supplied MTU and computes IPv4 header and IPv4/IPv6 UDP checksums. Unit tests independently verify the tuple swap, checksums over an odd-length body, and rejection of oversized or mismatched requests. The encoder has no external networking permissions and the release app still excludes the debug relay service.
- Local validation with the shared reply encoder passed all 126 Android JVM tests, debug lint and instrumentation APK assembly. Hosted API 35 execution is pending.
- Hosted API 35 run 47635232056 passed after integrating the flow table. Run 47635412233 at `6fe283a5a9434f473a69568191638f1683f938e4` passed all seven instrumentation tests and all PR checks with the shared reply encoder. It retained IPv4 relay and IPv6 DNS round trips, selective revocation, idle lease expiry, protected TCP fixture coverage, and release exclusion of the debug service.
- Next action is to wire these components into a production transport with owner-authenticated policy, protected outgoing sockets and trusted readiness/foreground changes. Retest general flow forwarding, DNS, and leak behavior on an authorized Pixel 7 Pro before changing Consumer NetGuard from Unsupported.

- Found that NetGuard policy lease expiry could be extended by a regressed clock reading. The lease policy now samples once per decision or grant, revokes outstanding temporary leases on a regression, and rejects new grants until the clock reaches its previous reading. The regression test verifies that an exact-flow grant cannot reappear after recovery. All 127 local Android JVM tests and debug lint passed. Hosted validation is pending. Next action is to verify hosted checks and wire the lease policy to owner authentication and trusted VPN lifecycle signals. Consumer NetGuard remains Unsupported.

- NetGuard policy now clears all temporary grants for a verified application when a packet decision observes that it is in the background. A regression test proves that the same app cannot reuse a grant for a second destination upon returning to the foreground and that another app retains its grant. All 128 local Android JVM tests and debug lint passed. This change handles background observations during packet decisions. Next action is to connect owner-authenticated grants, trusted Android lifecycle signals for idle-flow revocation, and protected production transport. Hosted Android validation and authorized Pixel 7 Pro acceptance remain pending.

- Wired Android's screen-off broadcast into the debug VPN probe. It revokes temporary grants and closes protected sockets under the relay lock, including idle flows. The packet gate and grant issuance now also require an interactive, unlocked device. All 128 local Android JVM tests, debug lint, and instrumentation APK assembly passed. Direct screen-off and wake verification is pending. Next action is to add an emulator case for screen-off revocation without a packet stimulus, then verify owner-authenticated production forwarding and lifecycle handling. Consumer NetGuard remains Unsupported.

- Extended VPN instrumentation to open two protected UDP flows, turn the emulator screen off without sending additional packets, require retirement before the lease deadline, then wake the emulator and check that both flows are denied. Instrumentation APK assembly and debug lint passed locally. The hosted emulator run is pending. Next action is to inspect the hosted test result before connecting owner-authenticated grants and protected forwarding to the production lifecycle.

- Found that the second lease round in the screen-off regression would overwrite the host's original socket-port evidence used by the selective-revocation check. The observer now acknowledges every allowed probe and preserves the first port observed for each lease marker. A local loopback check used two distinct source ports and verified both replies and preservation of the first port. Next action is to check the hosted emulator and host observer results together at the updated revision, then continue owner-authenticated production VPN integration.

- Hardened GateKeeper owner dashboard and evidence-export sessions against regressed monotonic readings. Both scopes are revoked on regression, and clock recovery requires a fresh credential confirmation. A regression test verifies that an existing export fails after recovery. All 129 local Android JVM tests and debug lint passed. Next action is to inspect hosted emulator run 47636723958 for screen-off and observer results, then continue owner-authenticated NetGuard integration.

- Bound dashboard credential results to a single outstanding Android prompt in the current activity. A screen-off or explicit dashboard lock invalidates the request, and an invalidated prompt must return before a replacement can start. Recreated activities reject results for prompts they did not start. All 129 local Android JVM tests, debug lint, and instrumentation APK assembly passed. Direct credential prompt interruption remains a physical acceptance case. Next action is to verify hosted run 47636723958 and use purpose-specific authenticated requests when wiring production NetGuard grants.

- Hosted run 47636458469 passed after the screen-off handler change. Run 47636637191 completed Android instrumentation including the new screen-off and wake assertions, then failed the host port comparison because its observer preceded the evidence-preservation fix. Run 47636723958 with the fix is pending.
- Added an activity instrumentation assertion that a credential success callback without a pending prompt leaves the dashboard locked. Local instrumentation APK assembly and debug lint passed. Next action is to verify the hosted rerun and the new credential assertion, then proceed with the owner-authenticated NetGuard lifecycle.

- Hosted retry 47636723958 stopped before launching instrumentation. Maven Central returned HTTP 429 during resolution of the already-pinned coroutines dependency used by Android's test provider. Added the existing Maven Central mirror to the CI project repositories, restricted to the affected module. Verified the mirror serves the requested 1.6.4 POM. Next action is to confirm the new CI run reaches instrumentation and passes the screen-off, host port comparison, and unsolicited credential callback checks.

- Hosted run 47636871973 passed with the screen-off and wake assertions, host egress observer correction, and GateKeeper clock regression coverage. The CI mirror revision is being validated in run 47637294035.
- Made duplicate normalized NetGuard app/destination rules deterministic. If any equivalent rule requires foreground, all equivalent entries require foreground regardless of their order. The regression covers compressed and expanded IPv6 notation and both rule orders. All 130 local Android JVM tests and debug lint passed. Next action is to confirm hosted validation at the latest revision and continue production forwarding integration.

- Added idle leased-flow revalidation to the shared packet gate and wired it into the debug VPN scheduler. It rechecks VPN readiness, interactive unlock state, installed package signer, UID ambiguity, foreground and the exact flow lease, and revokes the affected app grants when identity or foreground fails. A unit test proves a signer change retires the grant and restoring the signer cannot revive it. All 131 local Android JVM tests, debug lint, and instrumentation APK assembly passed. Next action is hosted validation and connecting owner-authenticated requests to protected transport. Consumer NetGuard remains Unsupported.

- Moved UDP socket creation into shared NetGuard transport and switched the debug relay to it. It accepts only a numeric UDP peer, applies VPN protection before connecting the unbound socket, and closes on protection refusal or setup failure. The debug caller keeps its restricted IPv4 host and IPv6 loopback fixture destinations. All 133 local Android JVM tests, debug lint, and instrumentation APK assembly passed. Next action is hosted Android validation of pre-connect protection and then integration with owner-authenticated VPN forwarding. No production route is enabled.

- Added bounded UDP receive to the shared transport, using one byte beyond the caller limit to detect and drop a truncated oversized datagram. The debug relay uses the fixture reply length as its limit. A real loopback test sends an oversized matching prefix and then the valid datagram and verifies that only the latter is accepted. All 134 local Android JVM tests, debug lint, and instrumentation APK assembly passed. Next action is hosted validation of run 47637834725 and the current revision, then integrating protected forwarding with owner-authenticated policy and trusted Android lifecycle.

- Isolated recoverable UDP socket setup, send and receive failures to the selected debug flow. A refused socket setup does not consume a table slot or affect other flows, and a fresh policy decision is required after socket setup before send. TUN descriptor errors still halt the probe. All 135 local Android JVM tests, debug lint, and instrumentation APK assembly passed. Next action is to inspect hosted relay results and continue owner-authenticated production integration. No release route is enabled.

- Hosted runs 47637474943 and 47637661321 passed for duplicate-rule handling and idle identity revalidation, respectively. Added an Android instrumentation assertion that an oversized synthetic IPv6 DNS reply is dropped across the real fixture VPN and that a subsequent valid reply still reaches the client. Debug lint and instrumentation APK assembly passed locally. Next action is to inspect hosted results for the protected UDP transport and the new oversized-reply case, then continue production integration.

- Hosted run 47637834725 passed Android validation of the shared protected UDP socket setup. Expanded the CI release exclusion check to inspect DEX and native-library entries in both the APK and App Bundle while retaining the APK manifest check. Fresh local release APK and bundle builds passed, and the same check rejected the rebuilt debug APK and synthetic archives containing each fixture marker. These are unsigned release-variant builds. Next action is to check hosted validation of the later UDP regressions and finish owner-authenticated production forwarding before Pixel 7 Pro acceptance.

- Hosted run 47638004087 passed the bounded UDP receive change. CI now records the exact source commit and verified SHA-256 for its unsigned APK, App Bundle, and SBOM in the existing dependency inventory artifact. The exact CI shell block passed against all three local build outputs. The metadata labels these as unsigned build validation. Next action is to verify the hosted archive exclusion and checksum steps, then continue the remaining production NetGuard and physical acceptance gates.

- Moved the existing app-local dashboard lock to the top of the authenticated screen. Lock or activity teardown clears pending evidence export bytes and revokes the owner session. Picker cancellation or failure clears the pending bytes, and the worker clears the copied bytes after attempting a write. A new Android credential confirmation restores dashboard access. All 135 local Android JVM tests, debug lint, and instrumentation APK assembly passed. Device-wide Deadbolt remains Unsupported. Next action is hosted regression review and owner-authenticated production NetGuard integration.

- Hosted run 47638344887 passed the oversized IPv6 DNS reply regression. Added disposable-emulator instrumentation for a real Android credential prompt, explicit dashboard lock, and a second credential confirmation before access resumes. The case requires an initially uncredentialed emulator and removes its fixture PIN in a finally block. The first local build exposed a test view-helper return type mismatch, which was fixed. Local instrumentation APK assembly and debug lint passed. Next action is to inspect the hosted credential test, including PIN setup and cleanup, and continue production NetGuard integration. Physical-device acceptance remains pending.

- Exposed the app-local dashboard lock from the sensor, remote-access, communications, and evidence-history views. Extended the disposable-emulator credential case to lock from the communications posture view, verify it closes, and require a fresh Android credential confirmation. All 135 local Android JVM tests, debug lint, and instrumentation APK assembly passed. Hosted execution and Pixel 7 Pro acceptance remain pending. Next action is to inspect the hosted credential and archive integrity results and continue production VPN integration. Device-wide Deadbolt remains Unsupported.

- Hosted run 47638697119 passed and published the unsigned build evidence. Downloaded the evidence ZIP, verified its GitHub-reported SHA-256, verified the packaged SBOM against the internal checksum, and confirmed the recorded source was GitHub's synthetic PR merge commit with branch parent 8a28316. The APK and bundle hashes in this artifact describe CI build outputs rather than distributed binaries. CI now records the branch commit and checked-out tree alongside the build commit to make that distinction explicit. The exact revised shell step passed locally. Next action is hosted credential test review and the remaining production and physical-device gates.

- Added SignalGuard on-demand inventory for read, receive, and send SMS grants on packages visible to the current Android user. The view reuses the existing PackageManager grant and signer inventory and links to Android's notification listener settings for owner review. It requests no SMS permission and reads no message content. All 135 local Android JVM tests, debug lint, and instrumentation APK assembly passed. The emulator credential scenario now checks the inventory view before locking it. Next action is hosted credential and SignalGuard validation, followed by physical validation and production NetGuard integration. Carrier and modem capabilities are unchanged.

- Hosted run 47638879923 exposed a race in the oversize DNS assertion: another allowed query could overwrite the last packet decision. The test now waits for the observer to send and for a dedicated probe flag that persists after the drop. It still checks that the VPN client receives nothing from that datagram and accepts the valid reply. Local debug lint and instrumentation APK assembly passed. Next action is to verify the hosted test fixture and credential recovery, and continue the production and physical-device gates.
