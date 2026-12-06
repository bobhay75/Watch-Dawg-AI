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
        val sensorMonitoring = if (periodicCollectionEnabled) {
            CapabilityState.MONITORING_ONLY
        } else {
            CapabilityState.DISABLED
        }
        val sensorDetail = when {
            !periodicCollectionEnabled ->
                "No continuous scan is scheduled. An owner-started scan can still inventory declared permission grants."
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
            SentinelCapability("EyeLock", sensorMonitoring, sensorDetail),
            SentinelCapability("MicLock", sensorMonitoring, sensorDetail),
            SentinelCapability(
                "MirrorLock",
                if (secureWindowVerified) CapabilityState.ENFORCED else CapabilityState.ERROR,
                if (secureWindowVerified) {
                    "Android FLAG_SECURE is active on this Watch-Dawg screen only; system-wide casting and capture detection are unsupported."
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
                "The default phone and messaging apps can be reviewed. SIM changes, carrier forwarding, linked devices, and interception are not comprehensively observable."
            ),
            SentinelCapability(
                "NetGuard", CapabilityState.UNSUPPORTED,
                "A local VPN firewall is not implemented. No outbound traffic filtering is active."
            ),
            SentinelCapability(
                "GeoLock",
                if (periodicCollectionEnabled) CapabilityState.MONITORING_ONLY else CapabilityState.DISABLED,
                if (periodicCollectionEnabled) {
                    "Scheduled scans inventory declared location permission grants; they do not block location access."
                } else {
                    "No continuous scan is scheduled. Owner-started scans can inventory declared location grants."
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
                "Emergency lockdown and its recovery flow are not implemented."
            )
        )
    }

    fun managed(): SentinelCapability = SentinelCapability(
        "Managed tier", CapabilityState.UNSUPPORTED,
        "Device-owner enrollment and independently verified DevicePolicyManager restrictions are not implemented."
    )

    fun hardened(): SentinelCapability = SentinelCapability(
        "Hardened tier", CapabilityState.UNSUPPORTED,
        "No AOSP image, system service, SELinux policy, or kernel integration has been validated."
    )
}
