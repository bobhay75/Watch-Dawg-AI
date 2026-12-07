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
            val reviewedSession = session.traffic.sessionToken
            assertTrue(session.configureUploadReview(reviewedSession, 24))
            session.recordPolicyDenial()
            session.datagramForwarded(23)
            assertFalse(session.traffic.uploadReviewTriggered)
            session.datagramReturned()
            assertFalse(session.traffic.uploadReviewTriggered)
            session.datagramForwarded(1)
            assertTrue(session.traffic.uploadReviewTriggered)
            session.resetTraffic()
            assertFalse(session.configureUploadReview(reviewedSession, 24))
            assertNull(session.traffic.uploadReviewThreshold)
            assertFalse(session.traffic.uploadReviewTriggered)
        } finally {
            session.resetTraffic()
            session.status = NetGuardVpnStartRequest.Status.CLOSED
        }
    }
}
