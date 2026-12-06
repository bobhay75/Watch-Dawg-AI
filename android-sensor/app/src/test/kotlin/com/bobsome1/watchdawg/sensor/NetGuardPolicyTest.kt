package com.bobsome1.watchdawg.sensor

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NetGuardPolicyTest {
    private var now = 10_000L
    private val policy = NetGuardPolicy({ now })

    @Test
    fun deniesByDefaultAndRequiresReadyVpnUnlockedOwnerAndAttribution() {
        val metadata = metadata()
        assertEquals(NetGuardDecisionReason.VPN_NOT_READY,
            policy.decide(metadata, app, true, true, false).reason)
        assertEquals(NetGuardDecisionReason.OWNER_LOCKED,
            policy.decide(metadata, app, true, false, true).reason)
        assertEquals(NetGuardDecisionReason.UNATTRIBUTED_APPLICATION,
            policy.decide(metadata, null, true, true, true).reason)
        assertEquals(NetGuardDecisionReason.DEFAULT_DENY,
            policy.decide(metadata, app, true, true, true).reason)
    }

    @Test
    fun permitsOnlyExactTrustedIdentityDestinationProtocolAndPort() {
        policy.replaceRules(listOf(NetGuardRule(app, destination)))

        assertEquals(NetGuardDecisionReason.ALLOWED_BY_RULE,
            policy.decide(metadata(), app, true, true, true).reason)
        assertEquals(NetGuardDecisionReason.DEFAULT_DENY,
            policy.decide(metadata(port = 8443), app, true, true, true).reason)
        assertEquals(NetGuardDecisionReason.DEFAULT_DENY,
            policy.decide(metadata(), app.copy(signerSha256 = "b".repeat(64)), true, true, true).reason)
    }

    @Test
    fun backgroundTrafficNeedsExplicitRule() {
        policy.replaceRules(listOf(NetGuardRule(app, destination)))
        assertEquals(NetGuardDecisionReason.BACKGROUND_NOT_ALLOWED,
            policy.decide(metadata(), app, false, true, true).reason)
        policy.replaceRules(listOf(NetGuardRule(app, destination, allowInBackground = true)))
        assertEquals(NetGuardDecisionReason.ALLOWED_BY_RULE,
            policy.decide(metadata(), app, false, true, true).reason)
    }

    @Test
    fun temporaryLeaseRequiresTrustedOwnerAndExpiresOnMonotonicDeadline() {
        assertFalse(policy.authorizeTemporarily(app, destination, 5_000, false, true, true, true))
        assertFalse(policy.authorizeTemporarily(app, destination, 5_000, true, false, true, true))
        assertFalse(policy.authorizeTemporarily(app, destination, 5_000, true, true, false, true))
        assertFalse(policy.authorizeTemporarily(app, destination, 5_000, true, true, true, false))
        assertFalse(policy.authorizeTemporarily(app, destination, 5 * 60_000L + 1, true, true, true, true))
        assertTrue(policy.authorizeTemporarily(app, destination, 5_000, true, true, true, true))
        assertEquals(NetGuardDecisionReason.BACKGROUND_NOT_ALLOWED,
            policy.decide(metadata(), app, false, true, true).reason)
        assertEquals(0, policy.activeTemporaryAuthorizationCount())
        assertTrue(policy.authorizeTemporarily(app, destination, 5_000, true, true, true, true))
        assertEquals(NetGuardDecisionReason.ALLOWED_BY_TEMPORARY_LEASE,
            policy.decide(metadata(), app, true, true, true).reason)

        now += 5_000
        assertEquals(NetGuardDecisionReason.DEFAULT_DENY,
            policy.decide(metadata(), app, true, true, true).reason)
        assertEquals(0, policy.activeTemporaryAuthorizationCount())
    }

    @Test
    fun lockAndExplicitRevocationRemoveTemporaryExceptions() {
        assertTrue(policy.authorizeTemporarily(app, destination, 10_000, true, true, true, true))
        assertEquals(NetGuardDecisionReason.OWNER_LOCKED,
            policy.decide(metadata(), app, true, false, true).reason)
        assertEquals(0, policy.activeTemporaryAuthorizationCount())

        assertTrue(policy.authorizeTemporarily(app, destination, 10_000, true, true, true, true))
        policy.revokeAllTemporaryAuthorizations()
        assertEquals(NetGuardDecisionReason.DEFAULT_DENY,
            policy.decide(metadata(), app, true, true, true).reason)
    }

    @Test
    fun malformedOrNonInitialFragmentNeverPasses() {
        assertEquals(NetGuardDecisionReason.MALFORMED_PACKET,
            policy.decide(null, app, true, true, true).reason)
        val nonInitial = metadata().copy(fragmented = true, nonInitialFragment = true, destinationPort = null)
        assertEquals(NetGuardDecisionReason.MALFORMED_PACKET,
            policy.decide(nonInitial, app, true, true, true).reason)
    }

    private fun metadata(port: Int = 443) = IpPacketParser.Metadata(
        ipVersion = 4,
        sourceAddress = "192.0.2.4",
        destinationAddress = destination.address,
        protocolNumber = 6,
        sourcePort = 50_000,
        destinationPort = port,
        fragmented = false,
        nonInitialFragment = false,
        packetLength = 40,
    )

    companion object {
        private val app = NetGuardAppIdentity(10_123, "org.example.app", "a".repeat(64))
        private val destination = NetGuardDestination(4, "198.51.100.2", 6, 443)
    }
}
