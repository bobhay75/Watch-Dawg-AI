package com.bobsome1.watchdawg.sensor

import java.io.ByteArrayOutputStream
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class GateKeeperTest {
    private var now = 1L
    private var locked = false
    private val gate = GateKeeper({ now }, { locked })

    @Test
    fun credentialPromptCannotRecoverANewerDeadboltEngagement() {
        val original = Any()
        val newer = Any()
        val recovery = DeepSentinelActivity.CredentialRequest(true, original)
        val unlock = DeepSentinelActivity.CredentialRequest(false, original)
        assertTrue(recovery.authorizes(true, original))
        assertFalse(recovery.authorizes(true, newer))
        assertFalse(recovery.authorizes(false, original))
        assertTrue(unlock.authorizes(false, original))
        assertFalse(unlock.authorizes(false, newer))
        assertFalse(unlock.authorizes(true, original))
    }

    @Test
    fun deniesByDefaultAndExpiresAtTheMonotonicDeadline() {
        assertNull(gate.dashboardLease())
        assertNull(gate.authorizeExport())
        gate.credentialConfirmed()
        val lease = checkNotNull(gate.dashboardLease())
        now = lease.expiresAt - 1
        assertNotNull(gate.dashboardLease())
        now++
        assertNull(gate.dashboardLease())
        assertNull(gate.authorizeExport())
    }

    @Test
    fun clockRegressionInvalidatesBothScopesUntilFreshAuthentication() {
        gate.credentialConfirmed()
        val export = checkNotNull(gate.authorizeExport())
        now += 100
        assertNotNull(gate.dashboardLease())

        now--
        assertNull(gate.dashboardLease())
        gate.credentialConfirmed()
        now++
        assertNull(gate.dashboardLease())
        assertFalse(gate.consumeExport(export))
        gate.credentialConfirmed()
        assertNotNull(gate.dashboardLease())
    }

    @Test
    fun pickerCanUseOnlyOneExactExportWithoutKeepingDashboardOpen() {
        gate.credentialConfirmed()
        val dashboard = checkNotNull(gate.dashboardLease())
        val export = checkNotNull(gate.authorizeExport())
        gate.background(pickerPending = true)
        assertNull(gate.dashboardLease())
        assertFalse(gate.consumeExport(dashboard))
        assertTrue(gate.consumeExport(export))
        assertFalse(gate.consumeExport(export))
    }

    @Test
    fun checkingBeforeOpenDoesNotAuthorizeWritingAfterRevocation() {
        gate.credentialConfirmed()
        val export = checkNotNull(gate.authorizeExport())
        gate.background(pickerPending = true)
        val bytes = byteArrayOf(1, 2, 3)
        val destination = ByteArrayOutputStream()
        val result = runCatching {
            gate.writeExport(export, bytes, { false }) {
                gate.revokeAll()
                destination
            }
        }
        assertTrue(result.exceptionOrNull() is IllegalStateException)
        assertEquals(0, destination.size())
        assertArrayEquals(ByteArray(3), bytes)
        assertFalse(gate.consumeExport(export))
    }

    @Test
    fun validExportWritesOnceAndClearsTheSourceBuffer() {
        gate.credentialConfirmed()
        val export = checkNotNull(gate.authorizeExport())
        val bytes = byteArrayOf(1, 2, 3)
        val destination = ByteArrayOutputStream()
        gate.writeExport(export, bytes, { false }) { destination }
        assertArrayEquals(byteArrayOf(1, 2, 3), destination.toByteArray())
        assertArrayEquals(ByteArray(3), bytes)
        assertFalse(gate.consumeExport(export))
    }

    @Test
    fun pickerCancellationRevokesOnlyTheMatchingExport() {
        gate.credentialConfirmed()
        val first = checkNotNull(gate.authorizeExport())
        gate.cancelExport(first)
        assertFalse(gate.consumeExport(first))
        val second = checkNotNull(gate.authorizeExport())
        gate.cancelExport(first)
        assertTrue(gate.consumeExport(second))
        assertNotNull(gate.dashboardLease())
    }

    @Test
    fun exportInheritsTheSessionDeadline() {
        gate.credentialConfirmed()
        val dashboard = checkNotNull(gate.dashboardLease())
        now = dashboard.expiresAt - 1
        val export = checkNotNull(gate.authorizeExport())
        gate.background(pickerPending = true)
        now = dashboard.expiresAt
        assertFalse(gate.consumeExport(export))
    }

    @Test
    fun lockingRevokesBothScopesAndUnlockDoesNotRestoreThem() {
        gate.credentialConfirmed()
        val export = checkNotNull(gate.authorizeExport())
        locked = true
        assertNull(gate.dashboardLease())
        locked = false
        assertFalse(gate.consumeExport(export))
        assertNull(gate.dashboardLease())
    }

    @Test
    fun ordinaryBackgroundingAndFreshInstancesRejectExistingExports() {
        gate.credentialConfirmed()
        val export = checkNotNull(gate.authorizeExport())
        assertFalse(GateKeeper({ now }, { locked }).consumeExport(export))
        gate.background(pickerPending = false)
        assertFalse(gate.consumeExport(export))
        assertNull(gate.dashboardLease())
    }

    @Test
    fun aNewCredentialConfirmationInvalidatesThePreviousExport() {
        gate.credentialConfirmed()
        val old = checkNotNull(gate.authorizeExport())
        gate.credentialConfirmed()
        assertFalse(gate.consumeExport(old))
        assertNotNull(gate.dashboardLease())
    }
}
