# Watch-Dawg Deep Sentinel release packet

## Release notes

This candidate adds a first-run explanation and an authenticated control to delete local BlackBox history. Users can record posture on demand, review the verified journal, set retention, and export signed JSON. Separate Managed and VPN previews have their own acceptance gates.

## Feature inventory

| Entry point | Status | Scope |
| --- | --- | --- |
| Financial audit and reconciliation | Working in the tested MVP | Allocation, ledger reconciliation, anomaly review and approval-bound correction proposals. Live providers require operator configuration. |
| Optional AI explanations and backend | Working in CI fixtures. Production verification pending | Configured provider inputs, auth and persistence. |
| Field-security desk | Working in the local pilot | Sites, incidents, files, review, export and restore. Cloud backup and multi-user storage are unsupported. |
| KEY-9 | Working in CI fixtures | Brokered access, approval, policy and redacted audit. Target integrations require operator configuration. |
| Existing Sentinel | Working in CI fixtures | Snapshot ingest, replay checks, monitors, health and recovery. |
| Dashboard, GateKeeper and Deadbolt | Working on emulator | Android credential confirmation and local lock and recovery. Device-wide lockdown is unsupported. |
| EyeLock and MicLock | Monitoring only | Android camera availability and recording configuration counts. Other apps' identities and comprehensive sensor activity are unsupported. |
| MirrorLock | Working for the app window | Secure window and Android 15 self-recording visibility. System-wide screen mirroring and casting detection are unsupported. |
| GhostWatch, SignalGuard and GeoLock | Monitoring only | Android-reported administration, accessibility and debugging, communication roles, visible subscription changes and location settings. Carrier forwarding and interception detection are unsupported. |
| BlackBox | History, retention and export verified on emulator. Deletion device test pending | Encrypted local entries and signed export. Exported copies follow the chosen storage provider. |
| NetGuard | Scoped preview tests passed on emulator. Production firewall unsupported | Watch-Dawg UID counters in Consumer. Isolated UDP and fixed IPv4 TCP exchange in test editions. |
| Managed and Hardened | Managed incomplete. Hardened unsupported | Managed test controls require device-owner enrollment. Physical acceptance is pending. |
| Product page | Local staging template verified | Signed artifacts and production download checks are pending. |

## Store listing draft

**Title** · Watch-Dawg Deep Sentinel

**Short description** · Review Android security settings and keep a local, encrypted audit history.

**Description** · Unlock with your Android screen lock to review settings, app access, and reported changes. Record posture when you choose, review recent entries, and export signed evidence to a provider you select. You can delete local BlackBox history inside the app. No cloud account is required for Deep Sentinel. Observations and controls vary with Android version and device privileges.

**Staging page screenshots** · [Mobile](deep-sentinel-screenshots/staging-mobile.png) and [desktop](deep-sentinel-screenshots/staging-desktop.png). These show the local product page.

**Android images for review** · First-run explanation, posture overview, sensor coverage, and BlackBox review with synthetic entries. Approved images are pending. The Android dashboard uses secure-window protection. Label any store mockup as illustrative in the review packet.

**Data disclosure draft** · Deep Sentinel processes Android security settings and optional phone-state observations locally. BlackBox stores owner-requested observations in encrypted app storage. Export sends a readable file to the selected provider, which may sync it. Complete the store's app-wide disclosures after reviewing optional Watch-Dawg Sensor collection and configured backend or AI integrations. See [privacy disclosures](DEEP-SENTINEL-PRIVACY.md).

## Build and rollback checklist

- Match the merge tree to the Actions build provenance and verify APK, AAB, SBOM and source hashes. The Consumer package is com.bobsome1.watchdawg.sensor, minimum API 26, target API 35.
- Verify both public signer certificate pins. Record exact signed APK acceptance using the Pixel preflight and acceptance verifier. Cover fresh install, upgrade with existing records, first run, permission denial and revocation, offline recovery, reboot, alerts, export and deletion.
- Stage manifest-bound files on an isolated route. Verify applicable authentication, HTTPS, health, version, and downloaded hashes. Preserve the previous assets and routing configuration.
- On rollback, stop rollout and restore the previous verified site assets and route. For Android, prepare a forward update with the same signer and a higher version code. Preserve local data and rehearse recovery before rollout.
- Obtain Bob's approval for the exact build, deployment destination, and visibility before public release. Keep signing keys and tokens out of the repository, logs, and chat.

See the [security architecture](DEEP-SENTINEL-SECURITY-ARCHITECTURE.md) and [execution ledger](DEEP-SENTINEL-EXECUTION.md).
