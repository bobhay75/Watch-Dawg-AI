package com.bobsome1.watchdawg.sensor

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class IpPacketParserTest {
    @Test
    fun parsesIpv4TcpPortsWithOptionsWithoutExposingPayload() {
        val packet = ipv4(headerLength = 24, protocol = TCP, transport = ports(4321, 443, payload = 4))

        val metadata = IpPacketParser.parse(packet)

        assertEquals(4, metadata?.ipVersion)
        assertEquals("192.0.2.1", metadata?.sourceAddress)
        assertEquals("198.51.100.2", metadata?.destinationAddress)
        assertEquals(TCP, metadata?.protocolNumber)
        assertEquals(4321, metadata?.sourcePort)
        assertEquals(443, metadata?.destinationPort)
        assertFalse(metadata?.fragmented ?: true)
        assertEquals(packet.size, metadata?.packetLength)
    }

    @Test
    fun parsesIpv4UdpPortsOnFirstFragmentAndHidesPortsOnLaterFragments() {
        val first = ipv4(protocol = UDP, transport = ports(53000, 53, payload = 4), fragment = IPV4_MORE)
        val later = ipv4(protocol = UDP, transport = ports(0, 0, payload = 4), fragment = 1)

        val firstMetadata = IpPacketParser.parse(first)
        val laterMetadata = IpPacketParser.parse(later)

        assertEquals(53000, firstMetadata?.sourcePort)
        assertEquals(53, firstMetadata?.destinationPort)
        assertTrue(firstMetadata?.fragmented == true)
        assertNull(laterMetadata?.sourcePort)
        assertNull(laterMetadata?.destinationPort)
        assertTrue(laterMetadata?.nonInitialFragment == true)
    }

    @Test
    fun parsesIpv6UdpAfterHopByHopExtension() {
        val packet = ipv6(nextHeader = IPV6_HOP_BY_HOP, payload = byteArrayOf(
            UDP.toByte(), 0, 0, 0, 0, 0, 0, 0,
            0x14, 0xe9.toByte(), 0, 53, 0, 8, 0, 0,
        ))

        val metadata = IpPacketParser.parse(packet)

        assertEquals(6, metadata?.ipVersion)
        assertEquals(UDP, metadata?.protocolNumber)
        assertEquals(5353, metadata?.sourcePort)
        assertEquals(53, metadata?.destinationPort)
    }

    @Test
    fun parsesIpv6NonInitialFragmentWithoutReadingPorts() {
        val packet = ipv6(nextHeader = IPV6_FRAGMENT, payload = byteArrayOf(
            UDP.toByte(), 0, 0x00, 0x08, 0, 0, 0, 1,
            0x14, 0xe9.toByte(), 0, 53,
        ))

        val metadata = IpPacketParser.parse(packet)

        assertEquals(UDP, metadata?.protocolNumber)
        assertTrue(metadata?.fragmented == true)
        assertTrue(metadata?.nonInitialFragment == true)
        assertNull(metadata?.sourcePort)
        assertNull(metadata?.destinationPort)
    }

    @Test
    fun identifiesIpv6AtomicFragmentHeadersForPolicyReview() {
        val packet = ipv6(nextHeader = IPV6_FRAGMENT, payload = byteArrayOf(
            UDP.toByte(), 0, 0, 0, 0, 0, 0, 1,
            0x14, 0xe9.toByte(), 0, 53,
        ))

        val metadata = IpPacketParser.parse(packet)

        assertTrue(metadata?.fragmented == true)
        assertFalse(metadata?.nonInitialFragment ?: true)
        assertEquals(53, metadata?.destinationPort)
    }

    @Test
    fun rejectsTruncatedAndInconsistentPackets() {
        assertNull(IpPacketParser.parse(byteArrayOf(0x45)))
        assertNull(IpPacketParser.parse(ipv4(protocol = TCP, transport = ports(1, 2)).also { it[2] = 0; it[3] = 100 }))
        assertNull(IpPacketParser.parse(ipv6(nextHeader = IPV6_HOP_BY_HOP, payload = byteArrayOf(UDP.toByte()))))
    }

    @Test
    fun strictUdpChecksTheReadLengthAndCompleteTransportHeader() {
        val packet = ipv4(protocol = UDP, transport = byteArrayOf(0x14, 0xe9.toByte(), 0, 53, 0, 8, 0, 0))
        val buffer = packet.copyOf(1500)
        assertEquals(53, IpPacketParser.parse(buffer, packet.size, strict = true)?.destinationPort)
        assertNull(IpPacketParser.parse(buffer, packet.size + 1, strict = true))
        assertNull(IpPacketParser.parse(buffer, packet.size - 1, strict = true))
        buffer[25] = 9
        assertNull(IpPacketParser.parse(buffer, packet.size, strict = true))
    }

    @Test
    fun onlyStrictUdpParsingReportsPayloadBoundsInBothAddressFamilies() {
        val udp = byteArrayOf(0x14, 0xe9.toByte(), 0, 53, 0, 9, 0, 0, 0x42)
        val packets = listOf(ipv4(protocol = UDP, transport = udp) to 28, ipv6(UDP, udp) to 48)
        for ((frame, expectedOffset) in packets) {
            val metadata = checkNotNull(IpPacketParser.parse(frame, strict = true))
            assertEquals(expectedOffset, metadata.udpPayloadOffset)
            assertEquals(1, metadata.packetLength - expectedOffset)
            assertNull(IpPacketParser.parse(frame)?.udpPayloadOffset)
        }
    }

    @Test
    fun strictTcpRejectsIncompleteHeaderAndUnsupportedIpv6Extensions() {
        val tcp = ByteArray(20).also { ports(4321, 443).copyInto(it); it[12] = 0x50 }
        assertEquals(443, IpPacketParser.parse(ipv4(protocol = TCP, transport = tcp), strict = true)?.destinationPort)
        tcp[12] = 0x60
        assertNull(IpPacketParser.parse(ipv4(protocol = TCP, transport = tcp), strict = true))
        val withExtension = ipv6(IPV6_HOP_BY_HOP, byteArrayOf(UDP.toByte(), 0, 0, 0, 0, 0, 0, 0,
            0x14, 0xe9.toByte(), 0, 53, 0, 8, 0, 0))
        assertNull(IpPacketParser.parse(withExtension, strict = true))
    }

    @Test
    fun strictTcpIdentifiesOpeningSynInBothAddressFamilies() {
        val tcp = ByteArray(20)
        ports(4321, 443).copyInto(tcp)
        tcp[12] = 0x50
        byteArrayOf(0x81.toByte(), 0x34, 0x56, 0x78).copyInto(tcp, 4)
        for (flags in listOf(0x02, 0xc2, 0x12, 0x10, 0x06, 0x03)) {
            tcp[13] = flags.toByte()
            val expected = flags == 0x02 || flags == 0xc2
            for (packet in listOf(ipv4(protocol = TCP, transport = tcp), ipv6(TCP, tcp))) {
                val strict = checkNotNull(IpPacketParser.parse(packet, strict = true))
                assertEquals(expected, strict.opensTcpConnection)
                assertEquals(if (expected) 0x81345678.toInt() else null, strict.tcpOpeningSequence)
                assertFalse(checkNotNull(IpPacketParser.parse(packet)).opensTcpConnection)
            }
        }
    }

    @Test
    fun strictIpv6RejectsMappedEndpointsBeforeAttribution() {
        val udp = byteArrayOf(0x14, 0xe9.toByte(), 0, 53, 0, 8, 0, 0)
        for (offset in listOf(8, 24)) {
            val packet = ipv6(UDP, udp)
            byteArrayOf(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, -1, -64, 0, 2, 1)
                .copyInto(packet, offset)
            val metadata = checkNotNull(IpPacketParser.parse(packet))
            val endpoint = if (offset == 8) metadata.sourceAddress else metadata.destinationAddress
            assertTrue(endpoint.contains(':'))
            assertNull(IpPacketParser.parse(packet, strict = true))
        }
    }

    private fun ipv4(
        headerLength: Int = 20,
        protocol: Int,
        transport: ByteArray,
        fragment: Int = 0,
    ): ByteArray {
        val packet = ByteArray(headerLength + transport.size)
        packet[0] = ((4 shl 4) or (headerLength / 4)).toByte()
        packet[2] = (packet.size ushr 8).toByte()
        packet[3] = packet.size.toByte()
        packet[6] = (fragment ushr 8).toByte()
        packet[7] = fragment.toByte()
        packet[9] = protocol.toByte()
        packet[12] = 192.toByte()
        packet[13] = 0
        packet[14] = 2
        packet[15] = 1
        packet[16] = 198.toByte()
        packet[17] = 51
        packet[18] = 100
        packet[19] = 2
        transport.copyInto(packet, headerLength)
        return packet
    }

    private fun ipv6(nextHeader: Int, payload: ByteArray): ByteArray {
        val packet = ByteArray(40 + payload.size)
        packet[0] = 0x60
        packet[4] = (payload.size ushr 8).toByte()
        packet[5] = payload.size.toByte()
        packet[6] = nextHeader.toByte()
        packet[8] = 0x20
        packet[9] = 0x01
        packet[23] = 1
        packet[24] = 0x20
        packet[25] = 0x01
        packet[39] = 2
        payload.copyInto(packet, 40)
        return packet
    }

    private fun ports(source: Int, destination: Int, payload: Int = 0): ByteArray =
        ByteArray(4 + payload).also {
            it[0] = (source ushr 8).toByte()
            it[1] = source.toByte()
            it[2] = (destination ushr 8).toByte()
            it[3] = destination.toByte()
            for (index in 4 until it.size) it[index] = 0x5a
        }

    companion object {
        private const val TCP = 6
        private const val UDP = 17
        private const val IPV4_MORE = 0x2000
        private const val IPV6_HOP_BY_HOP = 0
        private const val IPV6_FRAGMENT = 44
    }
}
