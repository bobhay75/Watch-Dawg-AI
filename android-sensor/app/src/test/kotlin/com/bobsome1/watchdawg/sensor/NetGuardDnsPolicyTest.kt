package com.bobsome1.watchdawg.sensor

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NetGuardDnsPolicyTest {
    private val approved = setOf("fixture.invalid")

    @Test
    fun allowsExactCanonicalQuestionsAndRejectsOtherNames() {
        val packet = ByteArray(48) + question("FiXtUrE", 28)
        assertTrue(NetGuardDnsPolicy.permitsQuery(packet, 48, packet.size - 48, approved))
        assertTrue(permits(question("fixture", 1)))
        assertFalse(permits(question("blocked", 28)))
        assertFalse(permits(question("fixture", 16)))
    }

    @Test
    fun deniesUnsupportedOrIncompleteDnsFrames() {
        val query = question("fixture", 28)
        assertFalse(permits(query.copyOf(query.size - 1)))
        assertFalse(permits(query + byteArrayOf(0)))
        assertFalse(permits(query.copyOf().apply { this[2] = 0x81.toByte() }))
        assertFalse(permits(query.copyOf().apply { this[5] = 2 }))
        assertFalse(permits(query.copyOf().apply { this[11] = 1 }))
        assertFalse(permits(query.copyOf().apply { this[12] = 0xc0.toByte() }))
        assertFalse(NetGuardDnsPolicy.permitsQuery(query, Int.MAX_VALUE, query.size, approved))
    }

    @Test
    fun acceptsOnlyAnEmptyNegativeReplyForTheSameQuestion() {
        val query = question("fixture", 28)
        val frame = ByteArray(48) + query
        val response = query.copyOf().apply { this[2] = 0x81.toByte(); this[3] = 0x83.toByte() }
        fun matches(reply: ByteArray) = NetGuardDnsPolicy.matchesEmptyNegativeReply(frame, 48, query.size, reply)

        assertTrue(matches(response))
        assertFalse(matches(response.copyOf().apply { this[1] = 0x48 }))
        assertFalse(matches(response.copyOf().apply { this[13] = 'g'.code.toByte() }))
        assertFalse(matches(response.copyOf().apply { this[2] = 0x83.toByte() }))
        assertFalse(matches(response.copyOf().apply { this[2] = 0x80.toByte() }))
        assertFalse(matches(response.copyOf().apply { this[3] = 0x80.toByte() }))
        assertFalse(matches(response.copyOf().apply { this[7] = 1 }))
        assertFalse(matches(response + byteArrayOf(0)))
    }

    private fun permits(bytes: ByteArray) = NetGuardDnsPolicy.permitsQuery(bytes, 0, bytes.size, approved)

    @Test
    fun dnsNamesMustBeAuthorizedForTheExactApplicationAndResolver() {
        val owner = NetGuardAppIdentity(10_123, "org.example.dns", "a".repeat(64))
        val endpoint = NetGuardDestination(4, "192.0.2.53", 17, 53)
        val flow = NetGuardFlowKey(owner, NetGuardTransportTuple(NetGuardLocalEndpoint("192.0.2.1", 50001), endpoint))
        val policy = NetGuardPolicy({ 0L })
        val rule = NetGuardRule(owner, endpoint, dnsNames = approved)
        val query = question("fixture", 28)
        policy.replaceRules(listOf(rule))
        assertTrue(policy.permitsDnsQuery(flow, query, 0, query.size))
        assertFalse(policy.permitsDnsQuery(flow.copy(app = owner.copy(uid = owner.uid + 1)), query, 0, query.size))
        assertFalse(policy.permitsDnsQuery(flow.copy(tuple = flow.tuple.copy(remote = endpoint.copy(address = "192.0.2.54"))),
            query, 0, query.size))
        policy.replaceRules(listOf(rule, rule.copy(dnsNames = setOf("other.invalid"))))
        assertFalse(policy.permitsDnsQuery(flow, query, 0, query.size))
        assertFalse(policy.authorizeTemporarily(owner, endpoint, 1_000L, true, true, true, true))
    }

    @Test
    fun leaseOnlyResolverRulesDenyOtherTuplesAndExpireWithoutAStandingFallback() {
        var now = 100L
        val owner = NetGuardAppIdentity(10_123, "org.example.dns", "a".repeat(64))
        val endpoint = NetGuardDestination(4, "192.0.2.53", 17, 53)
        val local = NetGuardLocalEndpoint("192.0.2.1", 50_001)
        val policy = NetGuardPolicy({ now })
        val rule = NetGuardRule(owner, endpoint, dnsNames = approved, requireDnsLease = true)
        // A standing rule must not weaken a conflicting requirement for a lease.
        policy.replaceRules(listOf(rule.copy(requireDnsLease = false), rule))
        val query = question("fixture", 28)
        val packet = IpPacketParser.Metadata(4, local.address, endpoint.address, 17, local.port,
            endpoint.port, false, false, 28 + query.size)
        fun permits(flow: NetGuardFlowKey) = policy.permitsDnsQuery(flow, query, 0, query.size)

        assertFalse(policy.decide(packet, owner, true, true, true).allowed)
        assertFalse(policy.authorizeTemporarily(owner, endpoint, 100, true, true, true, true))
        assertTrue(policy.authorizeTemporarily(owner, endpoint, 100, true, true, true, true, local))
        val decision = policy.decide(packet, owner, true, true, true)
        assertTrue(decision.allowed)
        val flow = NetGuardFlowKey(owner, NetGuardTransportTuple(local, endpoint), decision.ruleGeneration,
            decision.leaseGeneration)
        assertTrue(permits(flow))
        assertFalse(permits(flow.copy(tuple = flow.tuple.copy(local = local.copy(port = 50_002)))))
        now += 100
        assertFalse(permits(flow))
        assertFalse(policy.decide(packet, owner, true, true, true).allowed)
        assertTrue(policy.authorizeTemporarily(owner, endpoint, 100, true, true, true, true, local))
        val renewed = policy.decide(packet, owner, true, true, true)
        assertTrue(renewed.allowed)
        assertFalse(permits(flow))
        assertTrue(permits(flow.copy(leaseGeneration = renewed.leaseGeneration)))
    }

    @Test
    fun positiveResponseRequiresCompleteDirectAnswersForTheApprovedQuestion() {
        val query = question("fixture", 1)
        val response = query.copyOf().apply { this[2] = 0x81.toByte(); this[3] = 0x80.toByte(); this[7] = 1 }
        val address = byteArrayOf(0xc0.toByte(), 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 0xc0.toByte(), 0, 2, 1)
        val valid = response + address
        fun matches(reply: ByteArray) = NetGuardDnsPolicy.matchesDirectAddressReply(query, 0, query.size, reply)

        assertTrue(matches(valid))
        assertTrue(matches(response + query.copyOfRange(12, query.size - 4) + address.copyOfRange(2, address.size)))
        assertFalse(matches(valid.copyOf(valid.size - 1)))
        assertFalse(matches(valid + byteArrayOf(0)))
        assertFalse(matches(valid.copyOf().apply { this[query.size + 1] = 13 }))
        assertFalse(matches(valid.copyOf().apply { this[query.size + 3] = 5 }))
        assertFalse(matches(valid.copyOf().apply { this[query.size + 11] = 3 }))
        assertFalse(matches(valid.copyOf().apply { this[11] = 1 }))
    }

    private fun question(label: String, type: Int) =
        byteArrayOf(0x4e, 0x47, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, label.length.toByte()) +
            label.encodeToByteArray() + byteArrayOf(7) + "invalid".encodeToByteArray() +
            byteArrayOf(0, 0, type.toByte(), 0, 1)
}
