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

    private fun question(label: String, type: Int) =
        byteArrayOf(0x4e, 0x47, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, label.length.toByte()) +
            label.encodeToByteArray() + byteArrayOf(7) + "invalid".encodeToByteArray() +
            byteArrayOf(0, 0, type.toByte(), 0, 1)
}
