package com.bobsome1.watchdawg.sensor

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.assertFalse
import org.junit.Test

class GhostWatchDebuggingTest {
    @Test
    fun onlyKnownTransitionsContributeToAChange() {
        val enabled = GhostWatchDebugging.parse("1")
        val disabled = GhostWatchDebugging.parse("0")
        val unknown = GhostWatchDebugging.parse(null)
        val current = GhostWatchDebugging(enabled, disabled)
        assertTrue(current.changedSettings(null).isEmpty())
        assertTrue(current.changedSettings(current).isEmpty())
        assertTrue(current.changedSettings(GhostWatchDebugging(unknown, GhostWatchDebugging.State.ERROR)).isEmpty())
        assertEquals(listOf("Developer options"), current.changedSettings(GhostWatchDebugging(disabled, unknown)))
        assertEquals(listOf("Developer options", "ADB debugging"),
            current.changedSettings(GhostWatchDebugging(disabled, enabled)))
        assertEquals(unknown, GhostWatchDebugging.parse("unexpected"))
    }

    @Test
    fun liveReviewRequiresBothObservationsWithinTheSameWindow() {
        val forward = GhostWatchReview()
        assertFalse(forward.serviceAdded(100))
        assertTrue(forward.adbEnabled(20_100))

        val reverse = GhostWatchReview()
        assertFalse(reverse.adbEnabled(100))
        assertTrue(reverse.serviceAdded(101))

        val stale = GhostWatchReview()
        assertFalse(stale.serviceAdded(100))
        assertFalse(stale.adbEnabled(20_101))
        assertFalse(GhostWatchReview().adbEnabled(20_101))
    }
}
