package com.bobsome1.watchdawg.sensor

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NetGuardUdpTransportTest {
    private val destination = NetGuardDestination(4, "127.0.0.1", 17, 5300)

    @Test
    fun protectsBeforeBindingAndConnectsToTheExactNumericPeer() {
        val socket = checkNotNull(NetGuardUdpTransport.open(destination, 200, { true }) {
            assertFalse(it.isBound)
            assertFalse(it.isConnected)
            true
        })
        socket.use {
            assertTrue(it.isConnected)
            assertEquals(destination.address, it.inetAddress.hostAddress)
            assertEquals(destination.port, it.port)
            assertEquals(200, it.soTimeout)
        }
    }

    @Test
    fun protectionDenialClosesTheSocketAndHostnamesAreRejectedBeforeProtection() {
        lateinit var refused: DatagramSocket
        assertNull(NetGuardUdpTransport.open(destination, 200, { true }) {
            refused = it
            false
        })
        assertTrue(refused.isClosed)
        assertNull(NetGuardUdpTransport.open(destination.copy(address = "localhost"), 200, { true }) {
            error("Hostnames must never reach the transport")
        })
    }

    @Test
    fun authorizationDenialSkipsSocketProtection() {
        assertNull(NetGuardUdpTransport.open(destination, 200, { false }) {
            error("An unauthorized socket must not be protected")
        })
    }

    @Test
    fun authorizationRevokedDuringProtectionClosesBeforeBinding() {
        var authorized = true
        var socket: DatagramSocket? = null
        assertNull(NetGuardUdpTransport.open(destination, 200, { authorized }) {
            socket = it
            authorized = false
            true
        })
        assertTrue(checkNotNull(socket).isClosed)
        assertFalse(checkNotNull(socket).isBound)
    }

    @Test
    fun authorizationRevokedAfterConnectClosesBeforeReturningSocket() {
        var socket: DatagramSocket? = null
        val authorized = { socket?.isConnected != true }
        assertNull(NetGuardUdpTransport.open(destination, 200, authorized) {
            socket = it
            true
        })
        assertTrue(checkNotNull(socket).isClosed)
    }

    @Test
    fun refusesSocketsChangedDuringProtection() {
        lateinit var changed: DatagramSocket
        assertNull(NetGuardUdpTransport.open(destination, 200, { true }) {
            changed = it
            it.bind(InetSocketAddress(InetAddress.getLoopbackAddress(), 0))
            true
        })
        assertTrue(changed.isClosed)
        assertNull(NetGuardUdpTransport.open(destination, 200, { true }) {
            it.close()
            true
        })
    }

    @Test
    fun rejectsMappedIpv6BeforeExemptingAnySocket() {
        assertNull(NetGuardUdpTransport.open(destination.copy(ipVersion = 6, address = "::ffff:127.0.0.1"), 200, { true }) {
            error("Mapped IPv6 addresses must never reach socket protection")
        })
    }

    @Test
    fun rejectsUnspecifiedBroadcastAndMulticastBeforeExemptingAnySocket() {
        listOf(
            destination.copy(address = "0.0.0.0"),
            destination.copy(address = "255.255.255.255"),
            destination.copy(address = "224.0.0.1"),
            destination.copy(ipVersion = 6, address = "::"),
            destination.copy(ipVersion = 6, address = "ff02::1"),
        ).forEach { endpoint ->
            assertNull(NetGuardUdpTransport.open(endpoint, 200, { true }) {
                error("A non-unicast destination must never reach socket protection")
            })
        }
    }

    @Test
    fun sendsAndReceivesOnTheExactIpv6LoopbackPeer() {
        val ipv6 = NetGuardDestination(6, "::1", 17, 5300)
        val address = checkNotNull(NetGuardIpLiteral.parse(ipv6.address, ipv6.ipVersion))
        DatagramSocket(0, address).use { peer ->
            peer.soTimeout = 1000
            val target = ipv6.copy(port = peer.localPort)
            val socket = checkNotNull(NetGuardUdpTransport.open(target, 1000, { true }) {
                assertFalse(it.isBound)
                true
            })
            socket.use {
                assertEquals(InetSocketAddress(address, peer.localPort), it.remoteSocketAddress)
                val payload = byteArrayOf(4, 5, 6)
                it.send(DatagramPacket(payload, payload.size))
                val inbound = DatagramPacket(ByteArray(payload.size + 1), payload.size + 1)
                peer.receive(inbound)
                assertArrayEquals(payload, inbound.data.copyOf(inbound.length))
                peer.send(DatagramPacket(payload, payload.size, inbound.socketAddress))
                assertArrayEquals(payload, NetGuardUdpTransport.receive(it, payload.size))
            }
        }
    }

    @Test
    fun sendsOnlyTheAuthorizedSliceToTheExactConnectedPeer() {
        val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        DatagramSocket(0, loopback).use { observer ->
            observer.soTimeout = 150
            val target = destination.copy(port = observer.localPort)
            val otherPort = if (target.port == 65535) target.port - 1 else target.port + 1
            val bytes = byteArrayOf(99, 1, 2, 3, 88)
            checkNotNull(NetGuardUdpTransport.open(target, 200, { true }) { true }).use { socket ->
                assertFalse(NetGuardUdpTransport.send(socket, target, bytes, 1, 3) { false })
                assertFalse(NetGuardUdpTransport.send(socket, target.copy(port = otherPort), bytes, 1, 3) { true })
                assertFalse(NetGuardUdpTransport.send(socket, target, bytes, Int.MAX_VALUE, 3) { true })
                val packet = DatagramPacket(ByteArray(16), 16)
                val denied = runCatching { observer.receive(packet) }.exceptionOrNull()
                assertTrue("The observer must receive no denied payload", denied is SocketTimeoutException)
                assertTrue(NetGuardUdpTransport.send(socket, target, bytes, 1, 3) { true })
                observer.soTimeout = 1_000
                observer.receive(packet)
                assertArrayEquals(byteArrayOf(1, 2, 3), packet.data.copyOf(packet.length))
            }
        }
    }

    @Test
    fun dropsOversizedRepliesInsteadOfReturningTheValidPrefix() {
        val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        DatagramSocket(0, loopback).use { peer ->
            val socket = checkNotNull(NetGuardUdpTransport.open(destination.copy(port = peer.localPort), 1000, { true }) { true })
            socket.use {
                val payload = byteArrayOf(1, 2, 3)
                val oversized = payload + byteArrayOf(4, 5)
                peer.send(DatagramPacket(oversized, oversized.size, loopback, socket.localPort))
                assertNull(NetGuardUdpTransport.receive(socket, payload.size))
                peer.send(DatagramPacket(payload, payload.size, loopback, socket.localPort))
                assertArrayEquals(payload, NetGuardUdpTransport.receive(socket, payload.size))
            }
        }
    }
}
