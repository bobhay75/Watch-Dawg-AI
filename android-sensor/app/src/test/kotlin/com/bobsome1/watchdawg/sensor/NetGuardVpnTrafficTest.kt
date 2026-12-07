package com.bobsome1.watchdawg.sensor

import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NetGuardVpnTrafficTest {
    @Test
    fun sessionThresholdTracksOnlyForwardedPayloadAndClearsOnReset() {
        val session = NetGuardVpnStartRequest
        session.resetTraffic()
        session.status = NetGuardVpnStartRequest.Status.OPEN
        try {
            session.configureUploadReview(24)
            session.recordPolicyDenial()
            session.datagramForwarded(23)
            assertFalse(session.traffic.uploadReviewTriggered)
            session.datagramReturned()
            assertFalse(session.traffic.uploadReviewTriggered)
            session.datagramForwarded(1)
            assertTrue(session.traffic.uploadReviewTriggered)
            session.resetTraffic()
            assertNull(session.traffic.uploadReviewThreshold)
            assertFalse(session.traffic.uploadReviewTriggered)
        } finally {
            session.resetTraffic()
            session.status = NetGuardVpnStartRequest.Status.CLOSED
        }
    }
}
