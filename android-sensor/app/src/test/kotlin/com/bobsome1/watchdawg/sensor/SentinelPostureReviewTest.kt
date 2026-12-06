package com.bobsome1.watchdawg.sensor

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SentinelPostureReviewTest {
    @Test
    fun reviewsTwoIncreasesWithinTheWindow() {
        val before = snapshot(1, 1_000, 1, 0)
        val after = snapshot(2, 301_000, 2, 1)
        assertTrue(hasReview(listOf(before, after)))
        val expired = after.copy(captureClock = DeepSentinelEvidence.CaptureClock(7, 301_001))
        assertFalse(hasReview(listOf(before, expired)))
        assertTrue(hasReview(listOf(before, after.copy(recordedAtMillis = 900))))
        assertFalse(hasReview(listOf(after, before)))
    }

    @Test
    fun oneIncreaseOrOneSnapshotDoesNotTriggerReview() {
        val before = snapshot(1, 1_000, 1, 0)
        val after = snapshot(2, 2_000, 2, 0)
        assertFalse(hasReview(listOf(after)))
        assertFalse(hasReview(listOf(before, after)))
    }

    @Test
    fun recordsAcrossBootsOrWithoutTrustedClockMetadataDoNotTriggerReview() {
        val before = snapshot(1, 1_000, 1, 0)
        val after = snapshot(2, 2_000, 2, 1)
        val rebooted = after.copy(captureClock = DeepSentinelEvidence.CaptureClock(8, 2_000))
        assertFalse(hasReview(listOf(before, rebooted)))
        assertFalse(hasReview(listOf(before, after.copy(captureClock = null))))
    }

    @Test
    fun preservesEarlierMatchesWithoutTreatingMissingRecordsAsConsecutive() {
        val first = snapshot(1, 1_000, 1, 0)
        val second = snapshot(2, 2_000, 2, 1)
        val fourth = snapshot(4, 3_000, 3, 2)
        val fifth = snapshot(5, 4_000, 3, 2)
        val sixth = snapshot(6, 5_000, 4, 3)

        assertEquals(mapOf(2L to 1L, 6L to 5L),
            SentinelPostureReview.accessReviews(listOf(first, second, fourth, fifth, sixth)))
    }

    private fun hasReview(records: List<DeepSentinelEvidence.Record>) =
        SentinelPostureReview.accessReviews(records).isNotEmpty()

    private fun snapshot(sequence: Long, time: Long, accessibility: Int, admins: Int) =
        DeepSentinelEvidence.Record(sequence, time, 1,
            DeepSentinelEvidence.Posture(true, accessibility, admins), "0".repeat(64),
            DeepSentinelEvidence.CaptureClock(7, time))
}
