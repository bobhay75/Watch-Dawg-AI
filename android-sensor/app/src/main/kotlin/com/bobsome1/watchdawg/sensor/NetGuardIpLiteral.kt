package com.bobsome1.watchdawg.sensor

import java.net.Inet6Address
import java.net.InetAddress

/** Parses unicast flow endpoints without performing DNS lookups. */
internal object NetGuardIpLiteral {
    fun parse(address: String, ipVersion: Int): InetAddress? = (when (ipVersion) {
        4 -> ipv4Octets(address)?.let { octets ->
            if (octets.all { it == 255 }) null
            else InetAddress.getByAddress(ByteArray(4) { octets[it].toByte() })
        }
        6 -> ipv6Words(address)?.let { words ->
            val bytes = ByteArray(16)
            for (index in words.indices) {
                bytes[index * 2] = (words[index] ushr 8).toByte()
                bytes[index * 2 + 1] = words[index].toByte()
            }
            if (isIpv4Mapped(bytes, 0)) null else Inet6Address.getByAddress(null, bytes, -1)
        }
        else -> null
    })?.takeUnless { it.isAnyLocalAddress || it.isMulticastAddress }

    // A mapped literal can select an IPv4 socket path despite its IPv6 representation.
    fun isIpv4Mapped(bytes: ByteArray, offset: Int): Boolean =
        (offset until offset + 10).all { bytes[it] == 0.toByte() } &&
            bytes[offset + 10] == (-1).toByte() && bytes[offset + 11] == (-1).toByte()

    private fun ipv4Octets(address: String): List<Int>? {
        if (address.length !in 7..15 || !IPV4_LITERAL.matches(address)) return null
        return address.split('.').map(String::toInt).takeIf { octets -> octets.all { it <= 255 } }
    }

    private fun ipv6Words(address: String): List<Int>? {
        if (address.length !in 2..45 || ':' !in address) return null
        val literal = if ('.' in address) {
            val octets = ipv4Octets(address.substringAfterLast(':')) ?: return null
            val high = ((octets[0] shl 8) or octets[1]).toString(16)
            val low = ((octets[2] shl 8) or octets[3]).toString(16)
            "${address.substringBeforeLast(':')}:$high:$low"
        } else address
        val halves = literal.split("::", limit = 3)
        if (halves.size > 2) return null
        val leading = parseIpv6Words(halves.first()) ?: return null
        val words = if (halves.size == 1) {
            if (leading.size != 8) return null
            leading
        } else {
            val trailing = parseIpv6Words(halves.last()) ?: return null
            val zeroWords = 8 - leading.size - trailing.size
            if (zeroWords < 1) return null
            leading + List(zeroWords) { 0 } + trailing
        }
        return words
    }

    private fun parseIpv6Words(half: String): List<Int>? {
        if (half.isEmpty()) return emptyList()
        return half.split(':').map { word ->
            if (!IPV6_WORD.matches(word)) return null
            word.toInt(16)
        }
    }

    private val IPV4_LITERAL = Regex("(?:0|[1-9][0-9]{0,2})(?:\\.(?:0|[1-9][0-9]{0,2})){3}")
    private val IPV6_WORD = Regex("[0-9a-fA-F]{1,4}")
}
