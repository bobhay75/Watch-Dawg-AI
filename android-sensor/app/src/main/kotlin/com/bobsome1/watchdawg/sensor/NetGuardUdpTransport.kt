package com.bobsome1.watchdawg.sensor

import java.io.Closeable
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.SocketTimeoutException

/** Opens a single peer socket with the VPN exemption applied before bind or connect. */
internal object NetGuardUdpTransport {
    sealed interface ProtectedSocket : Closeable

    private class PeerSocket(val socket: DatagramSocket, val peer: InetSocketAddress) : ProtectedSocket {
        override fun close() = socket.close()

        fun isConnectedToPeer(): Boolean = !socket.isClosed && socket.isConnected && socket.remoteSocketAddress == peer
    }

    fun open(
        destination: NetGuardDestination,
        timeoutMillis: Int,
        isAuthorized: () -> Boolean,
        protect: (DatagramSocket) -> Boolean,
    ): ProtectedSocket? = open(destination, timeoutMillis, isAuthorized, protect, bindUpstream = { true })

    fun open(
        destination: NetGuardDestination,
        timeoutMillis: Int,
        isAuthorized: () -> Boolean,
        protect: (DatagramSocket) -> Boolean,
        bindUpstream: (DatagramSocket) -> Boolean,
    ): ProtectedSocket? {
        if (timeoutMillis <= 0) return null
        val peer = peerAddress(destination) ?: return null
        if (!isAuthorized()) return null
        val socket = DatagramSocket(null)
        try {
            if (!protect(socket) || socket.isClosed || socket.isBound || socket.isConnected || !isAuthorized()) {
                socket.close()
                return null
            }
            if (!bindUpstream(socket) || socket.isClosed || socket.isBound || socket.isConnected || !isAuthorized()) {
                socket.close()
                return null
            }
            socket.soTimeout = timeoutMillis
            socket.connect(peer)
            if (socket.isClosed || !socket.isConnected || socket.remoteSocketAddress != peer || !isAuthorized()) {
                socket.close()
                return null
            }
            return PeerSocket(socket, peer)
        } catch (error: Exception) {
            socket.close()
            throw error
        }
    }

    /** The caller serializes this send with policy and socket revocation. */
    fun sendPacket(socket: ProtectedSocket, flow: NetGuardFlowKey, frame: ByteArray, frameLength: Int,
        isAuthorized: () -> Boolean, peer: NetGuardDestination = flow.tuple.remote): Boolean {
        val metadata = IpPacketParser.parse(frame, frameLength, strict = true) ?: return false
        val offset = metadata.udpPayloadOffset ?: return false
        val (local, remote) = flow.tuple
        if (metadata.ipVersion != remote.ipVersion || metadata.protocolNumber != remote.protocolNumber ||
            metadata.sourceAddress != local.address || metadata.sourcePort != local.port ||
            metadata.destinationAddress != remote.address || metadata.destinationPort != remote.port
        ) return false
        return send(socket, peer, frame, offset, frameLength - offset, isAuthorized)
    }

    fun send(socket: ProtectedSocket, destination: NetGuardDestination, packet: ByteArray, offset: Int,
        length: Int, isAuthorized: () -> Boolean): Boolean {
        val maxPayload = if (destination.ipVersion == 4) 65507 else 65527
        if (offset < 0 || length !in 0..maxPayload || offset > packet.size - length) return false
        val peer = peerAddress(destination) ?: return false
        val protected = socket as? PeerSocket ?: return false
        if (protected.peer != peer || !protected.isConnectedToPeer() || !isAuthorized()) return false
        protected.socket.send(DatagramPacket(packet, offset, length, peer))
        return true
    }

    private fun peerAddress(destination: NetGuardDestination): InetSocketAddress? {
        if (destination.protocolNumber != 17 || destination.port !in 1..65535) return null
        val address = NetGuardIpLiteral.parse(destination.address, destination.ipVersion) ?: return null
        return InetSocketAddress(address, destination.port)
    }

    enum class ReplyResult { WRITTEN, INVALID_DATAGRAM, REJECTED, AUTHORIZATION_ENDED, TIMEOUT, SOCKET_ERROR }

    /** Receives outside the flow lock and serializes reinjection with revocation. */
    fun forwardReply(
        socket: ProtectedSocket,
        flow: NetGuardFlowKey,
        maxPayloadBytes: Int,
        mtu: Int,
        flowLock: Any,
        peer: NetGuardDestination = flow.tuple.remote,
        approveReply: (ByteArray) -> Boolean,
        isAuthorized: () -> Boolean,
        write: (ByteArray) -> Unit,
    ): ReplyResult {
        val protected = socket as? PeerSocket ?: return ReplyResult.INVALID_DATAGRAM
        if (protected.peer != peerAddress(peer)) return ReplyResult.INVALID_DATAGRAM
        val reply = try {
            receive(socket, maxPayloadBytes) ?: return ReplyResult.INVALID_DATAGRAM
        } catch (_: SocketTimeoutException) {
            return ReplyResult.TIMEOUT
        } catch (_: IOException) {
            return ReplyResult.SOCKET_ERROR
        }
        try {
            if (!approveReply(reply)) return ReplyResult.REJECTED
            return synchronized(flowLock) {
                val current = { protected.isConnectedToPeer() && isAuthorized() }
                if (NetGuardUdpPacket.writeReply(flow.tuple, reply, mtu, current, write)) {
                    ReplyResult.WRITTEN
                } else {
                    ReplyResult.AUTHORIZATION_ENDED
                }
            }
        } finally {
            reply.fill(0)
        }
    }

    /** Discards a datagram that cannot fit without truncation. */
    fun receive(socket: ProtectedSocket, maxPayloadBytes: Int): ByteArray? {
        require(maxPayloadBytes in 0..65527)
        val protected = socket as? PeerSocket ?: return null
        if (!protected.isConnectedToPeer()) return null
        val buffer = ByteArray(maxPayloadBytes + 1)
        val reply = DatagramPacket(buffer, buffer.size)
        return try {
            protected.socket.receive(reply)
            if (!protected.isConnectedToPeer() || reply.socketAddress != protected.peer || reply.length > maxPayloadBytes) {
                null
            } else buffer.copyOf(reply.length)
        } finally {
            buffer.fill(0)
        }
    }
}
