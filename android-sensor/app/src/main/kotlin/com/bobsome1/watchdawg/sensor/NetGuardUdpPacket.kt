package com.bobsome1.watchdawg.sensor

import java.nio.ByteBuffer

/** Encodes one UDP reply from the previously authorized outbound tuple. */
internal object NetGuardUdpPacket {
    /** The caller serializes tunnel writes with flow revocation and owns the input payload. */
    fun writeReply(tuple: NetGuardTransportTuple, payload: ByteArray, mtu: Int,
        isAuthorized: () -> Boolean, write: (ByteArray) -> Unit): Boolean {
        if (!isAuthorized()) return false
        val frame = reply(tuple, payload, mtu) ?: return false
        try {
            if (!isAuthorized()) return false
            write(frame)
            return true
        } finally {
            frame.fill(0)
        }
    }

    fun reply(tuple: NetGuardTransportTuple, payload: ByteArray, mtu: Int): ByteArray? {
        val remote = tuple.remote
        if (remote.protocolNumber != UDP || remote.port !in 1..65535 || tuple.local.port !in 1..65535) return null
        val source = NetGuardIpLiteral.parse(remote.address, remote.ipVersion)?.address ?: return null
        val target = NetGuardIpLiteral.parse(tuple.local.address, remote.ipVersion)?.address ?: return null
        val ipv6 = remote.ipVersion == 6
        val ipLength = if (ipv6) 40 else 20
        val overhead = ipLength + 8
        if (mtu !in overhead..65535 || payload.size > mtu - overhead) return null
        val udpLength = 8 + payload.size
        val frame = ByteBuffer.allocate(ipLength + udpLength)
        if (ipv6) {
            frame.putInt(0x60000000).putShort(udpLength.toShort()).put(UDP.toByte()).put(64)
        } else {
            frame.put(0x45).put(0).putShort(frame.capacity().toShort())
            frame.putShort(0).putShort(0x4000).put(64).put(UDP.toByte()).putShort(0)
        }
        val addressOffset = frame.position()
        frame.put(source).put(target)
        frame.putShort(remote.port.toShort()).putShort(tuple.local.port.toShort())
            .putShort(udpLength.toShort()).putShort(0).put(payload)
        val bytes = frame.array()
        if (!ipv6) frame.putShort(10, checksum(bytes, 0, ipLength, 0).toShort())
        // The upper 16 bits of the IPv6 pseudoheader's length word are zero at this MTU.
        val pseudoSum = checksum(bytes, addressOffset, source.size + target.size, UDP + udpLength).inv() and 0xffff
        val udpChecksum = checksum(bytes, ipLength, udpLength, pseudoSum)
        frame.putShort(ipLength + 6, (if (udpChecksum == 0) 0xffff else udpChecksum).toShort())
        return bytes
    }

    private fun checksum(bytes: ByteArray, offset: Int, length: Int, initial: Int): Int {
        var sum = initial
        for (index in 0 until length) {
            sum += (bytes[offset + index].toInt() and 0xff) shl (if (index % 2 == 0) 8 else 0)
        }
        while (sum ushr 16 != 0) sum = (sum and 0xffff) + (sum ushr 16)
        return sum.inv() and 0xffff
    }

    private const val UDP = 17
}
