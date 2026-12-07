package com.bobsome1.watchdawg.sensor

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NetGuardPacketGateTest {
    @Test
    fun openingTcpPacketRequiresAnAttributedAuthorizedFlow() {
        val app = NetGuardAppIdentity(10123, "org.example.probe", "a".repeat(64))
        var owner = app.uid
        val identity = object : NetGuardIdentitySource {
            override val sdkInt = 35
            override fun ownerUid(tuple: NetGuardSocketTuple) = owner
            override fun identityForUid(uid: Int) = app
            override fun hasAmbiguousUid(uid: Int) = false
        }
        val remote = NetGuardDestination(4, "198.51.100.7", 6, 5300)
        val local = NetGuardLocalEndpoint("198.18.0.1", 30001)
        val policy = NetGuardPolicy({ 1L })
        val gate = NetGuardPacketGate(identity, policy, { true }, { true }, { true })
        val syn = "450000280000000040060000c6120001c6336407753114b400000001000000005002200000000000"
            .chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        assertFalse(gate.inspect(syn, syn.size).opensTcpConnection)
        assertTrue(policy.authorizeTemporarily(app, remote, 5000, true, true, true, true, local))
        val opening = gate.inspect(syn, syn.size)
        assertTrue(opening.opensTcpConnection)
        assertEquals(1, opening.tcpOpeningSequence)
        assertEquals(NetGuardTransportTuple(local, remote), checkNotNull(opening.flow).tuple)

        val ack = syn.copyOf().apply { this[33] = 0x10 }
        val admittedAck = gate.inspect(ack, ack.size)
        assertEquals(opening.flow, admittedAck.flow)
        assertFalse(admittedAck.opensTcpConnection)
        owner = app.uid + 1
        assertFalse(gate.inspect(syn, syn.size).opensTcpConnection)
    }

    @Test
    fun idleFlowIsRetiredWhenAndroidReportsADifferentSigner() {
        val app = NetGuardAppIdentity(10123, "org.example.probe", "a".repeat(64))
        var installedIdentity = app
        var owner = app.uid
        val identity = object : NetGuardIdentitySource {
            override val sdkInt = 35
            override fun ownerUid(tuple: NetGuardSocketTuple) = owner
            override fun identityForUid(uid: Int) = installedIdentity
            override fun hasAmbiguousUid(uid: Int) = false
        }
        val remote = NetGuardDestination(4, "198.51.100.7", 17, 5300)
        val local = NetGuardLocalEndpoint("198.18.0.1", 30001)
        val policy = NetGuardPolicy({ 1L })
        val gate = NetGuardPacketGate(identity, policy, { true }, { true }, { true })
        assertTrue(policy.authorizeTemporarily(app, remote, 5000, true, true, true, true, local))
        val frame = "4500001c0000000040110000c6120001c6336407753114b400080000"
            .chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        val flow = checkNotNull(gate.inspect(frame, frame.size).flow)
        assertTrue(gate.mayKeepTemporaryFlow(flow))

        owner = app.uid + 1
        assertFalse(gate.mayKeepTemporaryFlow(flow))
        owner = app.uid
        assertFalse(gate.mayKeepTemporaryFlow(flow))
        assertTrue(policy.authorizeTemporarily(app, remote, 5000, true, true, true, true, local))
        val replacement = checkNotNull(gate.inspect(frame, frame.size).flow)
        owner = app.uid + 1
        assertFalse(gate.mayKeepTemporaryFlow(flow))
        owner = app.uid
        assertTrue(gate.mayKeepTemporaryFlow(replacement))

        installedIdentity = app.copy(signerSha256 = "b".repeat(64))
        assertFalse(gate.mayKeepTemporaryFlow(replacement))
        installedIdentity = app
        assertFalse(gate.mayKeepTemporaryFlow(replacement))
    }

    @Test
    fun idleStandingFlowFollowsForegroundPolicyAndSocketOwnership() {
        val app = NetGuardAppIdentity(10123, "org.example.probe", "a".repeat(64))
        var owner = app.uid
        var foreground = true
        val identity = object : NetGuardIdentitySource {
            override val sdkInt = 35
            override fun ownerUid(tuple: NetGuardSocketTuple) = owner
            override fun identityForUid(uid: Int) = app
            override fun hasAmbiguousUid(uid: Int) = false
        }
        val rule = NetGuardRule(app, NetGuardDestination(4, "198.51.100.7", 17, 5300))
        val policy = NetGuardPolicy({ 1L }).apply { replaceRules(listOf(rule)) }
        val gate = NetGuardPacketGate(identity, policy, { true }, { true }, { foreground })
        val frame = "4500001c0000000040110000c6120001c6336407753114b400080000"
            .chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        val foregroundFlow = checkNotNull(gate.inspect(frame, frame.size).flow)
        assertTrue(gate.mayKeepStandingFlow(foregroundFlow))
        foreground = false
        assertFalse(gate.mayKeepStandingFlow(foregroundFlow))

        policy.replaceRules(listOf(rule.copy(allowInBackground = true)))
        val backgroundFlow = checkNotNull(gate.inspect(frame, frame.size).flow)
        assertFalse(gate.mayKeepStandingFlow(foregroundFlow))
        assertTrue(gate.mayKeepStandingFlow(backgroundFlow))
        owner = app.uid + 1
        assertFalse(gate.mayKeepStandingFlow(backgroundFlow))
    }

    @Test
    fun rechecksReadinessAfterAndroidAttribution() {
        val app = NetGuardAppIdentity(10123, "org.example.probe", "a".repeat(64))
        var ready = true
        val identity = object : NetGuardIdentitySource {
            override val sdkInt = 35
            override fun ownerUid(tuple: NetGuardSocketTuple): Int {
                ready = false
                return app.uid
            }
            override fun identityForUid(uid: Int) = app
            override fun hasAmbiguousUid(uid: Int) = false
        }
        val policy = NetGuardPolicy({ 1L }).apply {
            replaceRules(listOf(NetGuardRule(app, NetGuardDestination(4, "198.51.100.7", 17, 5300))))
        }
        val gate = NetGuardPacketGate(identity, policy, { ready }, { true }, { true })
        val frame = "4500001c0000000040110000c6120001c6336407753114b400080000"
            .chunked(2).map { it.toInt(16).toByte() }.toByteArray()

        val decision = gate.inspect(frame, frame.size)

        assertFalse(ready)
        assertEquals(NetGuardDecisionReason.VPN_NOT_READY, decision.decision.reason)
    }
}
