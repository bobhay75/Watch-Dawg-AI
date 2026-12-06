package com.bobsome1.watchdawg.sensor

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DeepSentinelCapabilitiesTest {
    @Test
    fun systemWideEnforcementIsNeverReportedAsActive() {
        val modules = DeepSentinelCapabilities.consumer(
            periodicCollectionEnabled = true,
            usageAccessGranted = true,
            secureWindowVerified = true,
            blackBoxState = CapabilityState.MONITORING_ONLY
        ).associateBy { it.name }

        assertEquals(CapabilityState.UNSUPPORTED, modules.getValue("GateKeeper").state)
        assertEquals(CapabilityState.MONITORING_ONLY, modules.getValue("EyeLock").state)
        assertEquals(CapabilityState.MONITORING_ONLY, modules.getValue("MicLock").state)
        assertEquals(CapabilityState.UNSUPPORTED, modules.getValue("NetGuard").state)
        assertEquals(CapabilityState.MONITORING_ONLY, modules.getValue("SignalGuard").state)
        assertEquals(CapabilityState.UNSUPPORTED, modules.getValue("Deadbolt").state)
        assertEquals(CapabilityState.MONITORING_ONLY, modules.getValue("BlackBox").state)
        assertEquals(CapabilityState.MONITORING_ONLY, modules.getValue("GhostWatch").state)
        assertEquals(CapabilityState.ENFORCED, modules.getValue("MirrorLock").state)
        assertTrue(modules.getValue("MirrorLock").detail.contains("this Watch-Dawg screen only"))
        assertFalse(modules.values.any { it.state == CapabilityState.ENFORCED && it.name != "MirrorLock" })
    }

    @Test
    fun monitoringStatusDoesNotClaimCurrentSensorUse() {
        val modules = DeepSentinelCapabilities.consumer(
            periodicCollectionEnabled = true,
            usageAccessGranted = true,
            secureWindowVerified = false,
            blackBoxState = CapabilityState.ERROR
        ).associateBy { it.name }

        assertTrue(modules.getValue("EyeLock").detail.contains("does not expose other apps' live sensor use"))
        assertEquals(CapabilityState.ERROR, modules.getValue("MirrorLock").state)
    }

    @Test
    fun onDemandPermissionReviewRemainsWhenCollectionIsDisabled() {
        val modules = DeepSentinelCapabilities.consumer(
            periodicCollectionEnabled = false,
            usageAccessGranted = false,
            secureWindowVerified = true,
            blackBoxState = CapabilityState.DISABLED
        ).associateBy { it.name }

        assertEquals(CapabilityState.MONITORING_ONLY, modules.getValue("EyeLock").state)
        assertEquals(CapabilityState.MONITORING_ONLY, modules.getValue("MicLock").state)
        assertEquals(CapabilityState.MONITORING_ONLY, modules.getValue("GeoLock").state)
        assertEquals(CapabilityState.DISABLED, modules.getValue("BlackBox").state)
        assertEquals(CapabilityState.UNSUPPORTED, DeepSentinelCapabilities.managed(false, null).state)
        assertEquals(CapabilityState.UNSUPPORTED, DeepSentinelCapabilities.hardened().state)
    }

    @Test
    fun managedPreviewReportsEnrollmentWithoutClaimingPhysicalValidation() {
        assertEquals(CapabilityState.DISABLED, DeepSentinelCapabilities.managed(true, false).state)
        assertEquals(CapabilityState.ERROR, DeepSentinelCapabilities.managed(true, null).state)
        assertEquals(CapabilityState.UNVERIFIED, DeepSentinelCapabilities.managed(true, true).state)
    }
}
