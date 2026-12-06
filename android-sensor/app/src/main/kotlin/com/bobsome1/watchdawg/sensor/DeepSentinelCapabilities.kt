package com.bobsome1.watchdawg.sensor

internal enum class CapabilityState(val label: String) {
    ENFORCED("Enforced"),
    MONITORING_ONLY("Monitoring only"),
    DISABLED("Disabled"),
    UNSUPPORTED("Unsupported"),
    UNVERIFIED("Unverified"),
    ERROR("Error")
}

internal data class SentinelCapability(
    val name: String,
    val state: CapabilityState,
    val detail: String
)

/** Status text is derived from verified local app state, not a stored green/healthy flag. */
internal object DeepSentinelCapabilities {
    fun consumer(
        periodicCollectionEnabled: Boolean,
        usageAccessGranted: Boolean,
        secureWindowVerified: Boolean,
        blackBoxState: CapabilityState
    ): List<SentinelCapability> {
        val sensorDetail = when {
            !periodicCollectionEnabled ->
                "Review Android-reported grants on demand. Scheduled inventory is disabled."
            !usageAccessGranted ->
                "Scheduled scans inventory declared camera and microphone grants. Without Usage Access, foreground transitions are unavailable."
            else ->
                "Scheduled scans can correlate foreground transitions with declared grants; Android does not expose other apps' live sensor use here."
        }
        return listOf(
            SentinelCapability(
                "GateKeeper", CapabilityState.UNSUPPORTED,
                "Consumer Android apps cannot revoke or gate another app's system permission grants."
            ),
            SentinelCapability(
                "EyeLock", CapabilityState.MONITORING_ONLY,
                "$sensorDetail The dashboard can also read the Android administrator camera policy.",
            ),
            SentinelCapability("MicLock", CapabilityState.MONITORING_ONLY, sensorDetail),
            SentinelCapability(
                "MirrorLock",
                if (secureWindowVerified) CapabilityState.ENFORCED else CapabilityState.ERROR,
                if (secureWindowVerified) {
                    "Android FLAG_SECURE is active on this Watch-Dawg screen only. The dashboard can read Android’s administrator capture policy. System-wide casting and capture detection are unsupported."
                } else {
                    "The protected-window flag could not be verified on this screen."
                }
            ),
            SentinelCapability(
                "GhostWatch", CapabilityState.MONITORING_ONLY,
                "Android-reported accessibility services and capabilities, device administrators, and debugging toggles can be reviewed. This does not establish malicious activity or provide containment."
            ),
            SentinelCapability(
                "SignalGuard", CapabilityState.MONITORING_ONLY,
                "Review default phone and messaging apps, and SMS permission grants for Android-visible packages. Optional phone state access shows active SIM counts. Carrier forwarding, SIM changes, linked devices, and interception are not comprehensively observable."
            ),
            SentinelCapability(
                "NetGuard", CapabilityState.UNSUPPORTED,
                "A local VPN firewall is not implemented. No outbound traffic filtering is active."
            ),
            SentinelCapability(
                "GeoLock",
                CapabilityState.MONITORING_ONLY,
                if (periodicCollectionEnabled) {
                    "Scheduled scans inventory declared location permission grants; they do not block location access."
                } else {
                    "Review Android-reported location grants on demand. Scheduled inventory is disabled."
                }
            ),
            SentinelCapability(
                "BlackBox", blackBoxState,
                when (blackBoxState) {
                    CapabilityState.MONITORING_ONLY -> "Owner-triggered posture records are encrypted locally and integrity-checked when read; continuous event collection is not active."
                    CapabilityState.DISABLED -> "No Deep Sentinel posture records exist yet. The owner may start recording from this dashboard."
                    CapabilityState.ERROR -> "Evidence could not be decrypted or verified. Do not trust the stored journal."
                    else -> "Owner-triggered encrypted posture evidence is available; no continuous event collection is active."
                }
            ),
            SentinelCapability(
                "Deadbolt", CapabilityState.UNSUPPORTED,
                "Engage Deadbolt to lock this dashboard and revoke its export authorization. Recovery requires the Android screen lock. Device-wide emergency lockdown is unsupported."
            )
        )
    }

    fun managed(preview: Boolean, enrolled: Boolean?): SentinelCapability {
        val (state, detail) = when {
            !preview -> CapabilityState.UNSUPPORTED to
                "Device-owner policy controls are available only in the separate Managed test build."
            enrolled == null -> CapabilityState.ERROR to
                "Android device-owner enrollment could not be read."
            !enrolled -> CapabilityState.DISABLED to
                "Enroll this test installation as Android device owner to access policy controls."
            else -> CapabilityState.UNVERIFIED to
                "Android confirms device-owner enrollment. Review camera, screen capture, and location sharing policies. Physical-device validation is pending."
        }
        return SentinelCapability("Managed tier", state, detail)
    }

    fun hardened(): SentinelCapability = SentinelCapability(
        "Hardened tier", CapabilityState.UNSUPPORTED,
        "No AOSP image, system service, SELinux policy, or kernel integration has been validated."
    )
}
