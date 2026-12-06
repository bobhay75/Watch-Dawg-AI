package com.bobsome1.watchdawg.sensor

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class NetGuardPacketGateTest {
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
