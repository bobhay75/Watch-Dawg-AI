package com.bobsome1.watchdawg.sensor

import java.nio.ByteBuffer
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class NetGuardUdpPacketTest {
    @Test
    fun dropsARevokedReplyAndWipesTheEncodedFrameAfterWriteFailure() {
        val tuple = NetGuardTransportTuple(NetGuardLocalEndpoint("192.0.2.4", 51000),
            NetGuardDestination(4, "198.51.100.7", 17, 5300))
        val payload = byteArrayOf(1, 2, 3)
        var checks = 0
        assertFalse(NetGuardUdpPacket.writeReply(tuple, payload, 1500, { ++checks == 1 }) {
            error("Revoked UDP reply reached the tunnel")
        })
        assertEquals(2, checks)

        lateinit var attemptedFrame: ByteArray
        assertThrows(java.io.IOException::class.java) {
            NetGuardUdpPacket.writeReply(tuple, payload, 1500, { true }) {
                attemptedFrame = it
                assertArrayEquals(payload, it.copyOfRange(28, it.size))
                throw java.io.IOException("Fixture tunnel write failed")
            }
        }
        assertArrayEquals(ByteArray(attemptedFrame.size), attemptedFrame)
    }

    @Test
    fun producesChecksummedRepliesWithTheReversedTupleForBothFamilies() {
        val payload = byteArrayOf(0x57, 0x44, 0x21)
        val fixtures = listOf(
            NetGuardTransportTuple(NetGuardLocalEndpoint("192.0.2.4", 51000),
                NetGuardDestination(4, "198.51.100.7", 17, 5300)),
            NetGuardTransportTuple(NetGuardLocalEndpoint("fd00::1", 51000),
                NetGuardDestination(6, "2001:db8::7", 17, 5300)),
        )
        for (tuple in fixtures) {
            val family = tuple.remote.ipVersion
            val frame = requireNotNull(NetGuardUdpPacket.reply(tuple, payload, 1500))
            val parsed = requireNotNull(IpPacketParser.parse(frame, strict = true))
            val source = requireNotNull(NetGuardIpLiteral.parse(tuple.remote.address, family))
            val destination = requireNotNull(NetGuardIpLiteral.parse(tuple.local.address, family))
            assertEquals(source.hostAddress, parsed.sourceAddress)
            assertEquals(destination.hostAddress, parsed.destinationAddress)
            assertEquals(tuple.remote.port, parsed.sourcePort)
            assertEquals(tuple.local.port, parsed.destinationPort)
            val headerLength = if (family == 4) 20 else 40
            assertArrayEquals(payload, frame.copyOfRange(headerLength + 8, frame.size))
            val udp = frame.copyOfRange(headerLength, frame.size)
            val pseudoHeader = if (family == 4) {
                ByteBuffer.allocate(4).put(0).put(17).putShort(udp.size.toShort()).array()
            } else {
                ByteBuffer.allocate(8).putInt(udp.size).putInt(17).array()
            }
            assertEquals(65535, wordSum(source.address + destination.address + pseudoHeader + udp))
            if (family == 4) assertEquals(65535, wordSum(frame.copyOf(headerLength)))
        }
    }

    @Test
    fun rejectsAnOversizedDatagramAndMismatchedTuple() {
        val tuple = NetGuardTransportTuple(NetGuardLocalEndpoint("192.0.2.4", 51000),
            NetGuardDestination(4, "198.51.100.7", 17, 5300))
        assertNull(NetGuardUdpPacket.reply(tuple, ByteArray(1473), 1500))
        assertNull(NetGuardUdpPacket.reply(tuple.copy(remote = tuple.remote.copy(protocolNumber = 6)), ByteArray(0), 1500))
        assertNull(NetGuardUdpPacket.reply(tuple.copy(local = tuple.local.copy(address = "fd00::1")), ByteArray(0), 1500))
    }

    private fun wordSum(bytes: ByteArray): Int {
        var sum = bytes.toList().chunked(2).sumOf { pair ->
            ((pair[0].toInt() and 0xff) shl 8) or (pair.getOrNull(1)?.toInt()?.and(0xff) ?: 0)
        }
        while (sum > 65535) sum = (sum and 65535) + (sum ushr 16)
        return sum
    }
}
