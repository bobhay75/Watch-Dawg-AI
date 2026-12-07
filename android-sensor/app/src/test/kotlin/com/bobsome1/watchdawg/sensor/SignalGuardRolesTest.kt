package com.bobsome1.watchdawg.sensor

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SignalGuardRolesTest {
    @Test
    fun comparesOnlyRolesReportedInBothReviews() {
        val previous = SignalGuardRoles("org.example.phone", null)
        val changed = SignalGuardRoles("org.example.other.phone", "org.example.sms")
        assertEquals(setOf(SignalGuardRoles.Role.PHONE), changed.changesSince(previous))
        assertTrue(changed.changesSince(null).isEmpty())
        assertTrue(previous.changesSince(changed.copy(phone = null)).isEmpty())
        assertTrue(changed.changesSince(changed).isEmpty())
    }

    @Test
    fun correlationRequiresTwoVerifiedObservationsAndReportsLowSeverity() {
        val roles = setOf(SignalGuardRoles.Role.MESSAGING)
        assertNull(SignalGuardRoles.reviewMessage(roles, null, 100L, 100L))
        assertNull(SignalGuardRoles.reviewMessage(emptySet(), SignalGuardSubscriptions.Change.COUNTS, 100L, 100L))
        val assignment = SignalGuardSubscriptions.Change.ASSIGNMENT
        assertNull(SignalGuardRoles.reviewMessage(roles, assignment, 100L, 99L))
        assertNull(SignalGuardRoles.reviewMessage(roles, assignment, 100L, 20_101L))
        val review = checkNotNull(SignalGuardRoles.reviewMessage(roles, assignment, 100L, 20_100L))
        assertTrue(review.contains("Low severity"))
        assertTrue(review.contains("Routine device or carrier configuration"))
        assertFalse(review.contains("org.example"))
    }
}
