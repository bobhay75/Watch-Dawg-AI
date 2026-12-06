package com.bobsome1.watchdawg.sensor

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress

/** Opens a single peer socket with the VPN exemption applied before bind or connect. */
internal object NetGuardUdpTransport {
    fun open(
        destination: NetGuardDestination,
        timeoutMillis: Int,
        isAuthorized: () -> Boolean,
        protect: (DatagramSocket) -> Boolean,
    ): DatagramSocket? {
        if (timeoutMillis <= 0) return null
        val peer = peerAddress(destination) ?: return null
        if (!isAuthorized()) return null
        val socket = DatagramSocket(null)
        try {
            if (!protect(socket) || socket.isClosed || socket.isBound || socket.isConnected || !isAuthorized()) {
                socket.close()
                return null
            }
            socket.soTimeout = timeoutMillis
            socket.connect(peer)
            if (socket.isClosed || !socket.isConnected || socket.remoteSocketAddress != peer || !isAuthorized()) {
                socket.close()
                return null
            }
            return socket
        } catch (error: Exception) {
            socket.close()
            throw error
        }
    }

    /** The caller serializes this send with policy and socket revocation. */
    fun send(socket: DatagramSocket, destination: NetGuardDestination, packet: ByteArray, offset: Int,
        length: Int, isAuthorized: () -> Boolean): Boolean {
        val maxPayload = if (destination.ipVersion == 4) 65507 else 65527
        if (offset < 0 || length !in 0..maxPayload || offset > packet.size - length) return false
        val peer = peerAddress(destination) ?: return false
        if (socket.isClosed || !socket.isConnected || socket.remoteSocketAddress != peer || !isAuthorized()) return false
        socket.send(DatagramPacket(packet, offset, length, peer))
        return true
    }

    private fun peerAddress(destination: NetGuardDestination): InetSocketAddress? {
        if (destination.protocolNumber != 17 || destination.port !in 1..65535) return null
        val address = NetGuardIpLiteral.parse(destination.address, destination.ipVersion) ?: return null
        return InetSocketAddress(address, destination.port)
    }

    /** Discards a datagram that cannot fit without truncation. */
    fun receive(socket: DatagramSocket, maxPayloadBytes: Int): ByteArray? {
        require(maxPayloadBytes in 0..65527)
        val buffer = ByteArray(maxPayloadBytes + 1)
        val reply = DatagramPacket(buffer, buffer.size)
        return try {
            socket.receive(reply)
            if (reply.length > maxPayloadBytes) null else buffer.copyOf(reply.length)
        } finally {
            buffer.fill(0)
        }
    }
}
