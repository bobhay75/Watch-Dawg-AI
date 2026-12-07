package com.bobsome1.watchdawg.sensor

import java.net.Inet6Address
import java.net.InetAddress

/** Extracts only IP flow metadata from a packet. Payload bytes are never returned or retained. */
internal object IpPacketParser {
    data class Metadata(
        val ipVersion: Int,
        val sourceAddress: String,
        val destinationAddress: String,
        val protocolNumber: Int,
        val sourcePort: Int?,
        val destinationPort: Int?,
        val fragmented: Boolean,
        val nonInitialFragment: Boolean,
        val packetLength: Int,
        val udpPayloadOffset: Int? = null,
        val tcpOpeningSequence: Int? = null,
    ) {
        val opensTcpConnection: Boolean get() = tcpOpeningSequence != null
    }

    fun parse(packet: ByteArray, frameLength: Int = packet.size, strict: Boolean = false): Metadata? {
        if (frameLength !in 1..packet.size) return null
        return when ((packet[0].toInt() ushr 4) and 0x0f) {
            4 -> parseIpv4(packet, frameLength, strict)
            6 -> parseIpv6(packet, frameLength, strict)
            else -> null
        }
    }

    private fun parseIpv4(packet: ByteArray, frameLength: Int, strict: Boolean): Metadata? {
        if (frameLength < IPV4_MIN_HEADER) return null
        val headerLength = (packet[0].toInt() and 0x0f) * 4
        val totalLength = u16(packet, 2)
        if (headerLength < IPV4_MIN_HEADER || headerLength > totalLength || totalLength > frameLength) return null

        val fragment = u16(packet, 6)
        val fragmentOffset = fragment and IPV4_FRAGMENT_OFFSET_MASK
        val moreFragments = fragment and IPV4_MORE_FRAGMENTS != 0
        val protocol = packet[9].toInt() and 0xff
        if (strict && (totalLength != frameLength || headerLength != IPV4_MIN_HEADER ||
                fragment and 0xbfff != 0 || !validTransport(packet, headerLength, totalLength, protocol))) return null
        val ports = if (fragmentOffset == 0) readPorts(packet, headerLength, totalLength, protocol) else null

        return Metadata(
            ipVersion = 4,
            sourceAddress = address(packet, 12, IPV4_ADDRESS_LENGTH),
            destinationAddress = address(packet, 16, IPV4_ADDRESS_LENGTH),
            protocolNumber = protocol,
            sourcePort = ports?.first,
            destinationPort = ports?.second,
            fragmented = moreFragments || fragmentOffset != 0,
            nonInitialFragment = fragmentOffset != 0,
            packetLength = totalLength,
            udpPayloadOffset = if (strict && protocol == UDP) headerLength + UDP_HEADER_LENGTH else null,
            tcpOpeningSequence = if (strict && protocol == TCP) openingSequence(packet, headerLength) else null,
        )
    }

    private fun parseIpv6(packet: ByteArray, frameLength: Int, strict: Boolean): Metadata? {
        if (frameLength < IPV6_HEADER_LENGTH) return null
        val payloadLength = u16(packet, 4)
        if (payloadLength == 0 && frameLength != IPV6_HEADER_LENGTH) return null // Jumbograms are unsupported.
        val totalLength = IPV6_HEADER_LENGTH + payloadLength
        if (totalLength > frameLength) return null

        var nextHeader = packet[6].toInt() and 0xff
        if (strict && (totalLength != frameLength ||
                NetGuardIpLiteral.isIpv4Mapped(packet, 8) || NetGuardIpLiteral.isIpv4Mapped(packet, 24) ||
                !validTransport(packet, IPV6_HEADER_LENGTH, totalLength, nextHeader))) return null
        var offset = IPV6_HEADER_LENGTH
        var extensionCount = 0
        var fragmented = false
        var nonInitialFragment = false

        while (nextHeader in IPV6_EXTENSION_HEADERS) {
            if (extensionCount++ >= MAX_IPV6_EXTENSION_HEADERS) return null
            if (nextHeader == IPV6_FRAGMENT) {
                if (offset + IPV6_FRAGMENT_HEADER_LENGTH > totalLength) return null
                val fragment = u16(packet, offset + 2)
                val fragmentOffset = (fragment and IPV6_FRAGMENT_OFFSET_MASK) ushr 3
                // Record presence of the Fragment header, including atomic fragments, so a
                // policy layer can consistently reject traffic it does not reassemble.
                fragmented = true
                nonInitialFragment = fragmentOffset != 0
                nextHeader = packet[offset].toInt() and 0xff
                offset += IPV6_FRAGMENT_HEADER_LENGTH
                if (nonInitialFragment) break
            } else {
                if (offset + 2 > totalLength) return null
                val lengthUnit = packet[offset + 1].toInt() and 0xff
                val extensionLength = when (nextHeader) {
                    IPV6_AUTHENTICATION_HEADER -> (lengthUnit + 2) * 4
                    else -> (lengthUnit + 1) * 8
                }
                if (extensionLength < 8 || offset + extensionLength > totalLength) return null
                nextHeader = packet[offset].toInt() and 0xff
                offset += extensionLength
            }
        }

        val ports = if (!nonInitialFragment) readPorts(packet, offset, totalLength, nextHeader) else null
        return Metadata(
            ipVersion = 6,
            sourceAddress = address(packet, 8, IPV6_ADDRESS_LENGTH),
            destinationAddress = address(packet, 24, IPV6_ADDRESS_LENGTH),
            protocolNumber = nextHeader,
            sourcePort = ports?.first,
            destinationPort = ports?.second,
            fragmented = fragmented,
            nonInitialFragment = nonInitialFragment,
            packetLength = totalLength,
            udpPayloadOffset = if (strict && nextHeader == UDP) offset + UDP_HEADER_LENGTH else null,
            tcpOpeningSequence = if (strict && nextHeader == TCP) openingSequence(packet, offset) else null,
        )
    }

    private fun openingSequence(packet: ByteArray, offset: Int): Int? {
        if ((packet[offset + 13].toInt() and 0x3f) != 0x02) return null
        return (u16(packet, offset + 4) shl 16) or u16(packet, offset + 6)
    }

    private fun validTransport(packet: ByteArray, offset: Int, end: Int, protocol: Int): Boolean {
        val length = end - offset
        val validHeader = when (protocol) {
            UDP -> length >= UDP_HEADER_LENGTH && u16(packet, offset + 4) == length
            TCP -> length >= 20 && ((packet[offset + 12].toInt() and 0xf0) ushr 2) in 20..length
            else -> false
        }
        return validHeader && u16(packet, offset) != 0 && u16(packet, offset + 2) != 0
    }

    private fun readPorts(packet: ByteArray, offset: Int, end: Int, protocol: Int): Pair<Int, Int>? {
        if (protocol != TCP && protocol != UDP || offset < 0 || offset + 4 > end) return null
        return u16(packet, offset) to u16(packet, offset + 2)
    }

    private fun address(packet: ByteArray, offset: Int, length: Int): String {
        val bytes = packet.copyOfRange(offset, offset + length)
        val address = if (length == IPV6_ADDRESS_LENGTH) Inet6Address.getByAddress(null, bytes, -1)
        else InetAddress.getByAddress(bytes)
        return requireNotNull(address.hostAddress)
    }

    private fun u16(packet: ByteArray, offset: Int): Int =
        ((packet[offset].toInt() and 0xff) shl 8) or (packet[offset + 1].toInt() and 0xff)

    private const val IPV4_MIN_HEADER = 20
    private const val IPV4_ADDRESS_LENGTH = 4
    private const val IPV6_HEADER_LENGTH = 40
    private const val IPV6_ADDRESS_LENGTH = 16
    private const val IPV6_FRAGMENT_HEADER_LENGTH = 8
    private const val IPV4_FRAGMENT_OFFSET_MASK = 0x1fff
    private const val IPV4_MORE_FRAGMENTS = 0x2000
    private const val IPV6_FRAGMENT_OFFSET_MASK = 0xfff8
    private const val IPV6_FRAGMENT = 44
    private const val IPV6_AUTHENTICATION_HEADER = 51
    private const val MAX_IPV6_EXTENSION_HEADERS = 8
    private const val TCP = 6
    private const val UDP = 17
    private const val UDP_HEADER_LENGTH = 8
    private val IPV6_EXTENSION_HEADERS = setOf(0, 43, 44, 51, 60, 135, 139, 140)
}
