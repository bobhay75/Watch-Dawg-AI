package com.bobsome1.watchdawg.sensor

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SignalGuardSubscriptionsTest {
    private val first = SignalGuardSubscriptions.Assignment(31, 0)
    private val second = SignalGuardSubscriptions.Assignment(42, 1)

    @Test
    fun detectsChangedAssignmentsWithoutPublishingReferences() {
        val previous = SignalGuardSubscriptions(2, 1, setOf(first, second))
        val replacement = SignalGuardSubscriptions(2, 1, setOf(first, second.copy(subscriptionId = 73)))
        val movedSlot = SignalGuardSubscriptions(2, 1, setOf(first.copy(slot = 2), second))
        for (current in listOf(replacement, movedSlot)) {
            val result = current.describe(previous)
            assertTrue(result.contains("different visible subscription assignment"))
            assertFalse(result.contains("different counts"))
            assertFalse(result.contains("31") || result.contains("42") || result.contains("73"))
        }
    }

    @Test
    fun ignoresOrderingAndUnverifiedAssignments() {
        val previous = SignalGuardSubscriptions(2, 1, setOf(first, second))
        val expected = "Monitoring only · 2 visible active subscriptions, including 1 eSIM"
        assertEquals(expected, SignalGuardSubscriptions(2, 1, setOf(second, first)).describe(previous))
        assertEquals(expected, SignalGuardSubscriptions(2, 1, null).describe(previous))
        assertTrue(SignalGuardSubscriptions(1, 1, setOf(second)).describe(previous).contains("different counts"))
    }

    @Test
    fun missingEsimCountIsNotEvidenceOfAChange() {
        val known = SignalGuardSubscriptions(2, 1, setOf(first, second))
        val missing = known.copy(embedded = null)
        assertNull(missing.changeSince(known))
        assertNull(known.changeSince(missing))
        assertEquals(SignalGuardSubscriptions.Change.COUNTS, known.copy(embedded = 0).changeSince(known))
        assertEquals(SignalGuardSubscriptions.Change.COUNTS, missing.copy(active = 1).changeSince(known))
    }
}
