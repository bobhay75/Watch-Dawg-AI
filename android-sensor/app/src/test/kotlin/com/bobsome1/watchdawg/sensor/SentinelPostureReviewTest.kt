package com.bobsome1.watchdawg.sensor

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SentinelPostureReviewTest {
    @Test
    fun reviewsTwoIncreasesWithinTheWindow() {
        val before = snapshot(1, 1_000, 1, 0)
        val after = snapshot(2, 301_000, 2, 1)
        assertTrue(SentinelPostureReview.accessReview(listOf(before, after)))
        val expired = after.copy(captureClock = DeepSentinelEvidence.CaptureClock(7, 301_001))
        assertFalse(SentinelPostureReview.accessReview(listOf(before, expired)))
        assertTrue(SentinelPostureReview.accessReview(listOf(before, after.copy(recordedAtMillis = 900))))
        assertFalse(SentinelPostureReview.accessReview(listOf(after, before)))
    }

    @Test
    fun oneIncreaseOrOneSnapshotDoesNotTriggerReview() {
        val before = snapshot(1, 1_000, 1, 0)
        val after = snapshot(2, 2_000, 2, 0)
        assertFalse(SentinelPostureReview.accessReview(listOf(after)))
        assertFalse(SentinelPostureReview.accessReview(listOf(before, after)))
    }

    @Test
    fun recordsAcrossBootsOrWithoutTrustedClockMetadataDoNotTriggerReview() {
        val before = snapshot(1, 1_000, 1, 0)
        val after = snapshot(2, 2_000, 2, 1)
        val rebooted = after.copy(captureClock = DeepSentinelEvidence.CaptureClock(8, 2_000))
        assertFalse(SentinelPostureReview.accessReview(listOf(before, rebooted)))
        assertFalse(SentinelPostureReview.accessReview(listOf(before, after.copy(captureClock = null))))
    }

    private fun snapshot(sequence: Long, time: Long, accessibility: Int, admins: Int) =
        DeepSentinelEvidence.Record(sequence, time, 1,
            DeepSentinelEvidence.Posture(true, accessibility, admins), "0".repeat(64),
            DeepSentinelEvidence.CaptureClock(7, time))
}
