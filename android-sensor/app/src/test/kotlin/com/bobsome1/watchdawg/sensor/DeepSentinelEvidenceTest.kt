package com.bobsome1.watchdawg.sensor

import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class DeepSentinelEvidenceTest {
    private val initial = DeepSentinelEvidence.Record(
        1, 2, 1, DeepSentinelEvidence.Posture(true, 0, 1), "0".repeat(64)
    )
    private val second = initial.copy(sequence = 2, previousHash = initial.hash())

    @Test
    fun acceptsContiguousChainsAndRetainedSuffixes() {
        DeepSentinelEvidence.verifyChain(listOf(initial, second))
        DeepSentinelEvidence.verifyChain(listOf(second))
    }

    @Test
    fun rejectsMissingAndReorderedRecords() {
        assertThrows(IllegalArgumentException::class.java) {
            DeepSentinelEvidence.verifyChain(listOf(initial, second.copy(sequence = 3)))
        }
        assertThrows(IllegalArgumentException::class.java) {
            DeepSentinelEvidence.verifyChain(listOf(second, initial))
        }
    }

    @Test
    fun rejectsModifiedObservationAndInvalidAnchors() {
        val changed = initial.copy(posture = initial.posture.copy(deviceAdmins = 2))
        assertNotEquals(initial.hash(), changed.hash())
        assertThrows(IllegalArgumentException::class.java) {
            DeepSentinelEvidence.verifyChain(listOf(changed, second))
        }
        assertThrows(IllegalArgumentException::class.java) {
            DeepSentinelEvidence.verifyChain(listOf(second.copy(previousHash = "0".repeat(64))))
        }
    }
}
