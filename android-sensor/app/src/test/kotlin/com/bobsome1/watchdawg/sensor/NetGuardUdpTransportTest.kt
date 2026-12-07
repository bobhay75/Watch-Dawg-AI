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
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class NetGuardUdpTransportTest {
    private val destination = NetGuardDestination(4, "127.0.0.1", 17, 5300)

    @Test
    fun sendsOnlyTheDatagramMatchingTheAuthorizedFlow() {
        DatagramSocket(0, InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))).use { observer ->
            observer.soTimeout = 100
            val peer = destination.copy(port = observer.localPort)
            val local = NetGuardLocalEndpoint("192.0.2.4", 50_000)
            val flow = NetGuardFlowKey(NetGuardAppIdentity(10_123, "org.example.udp", "a".repeat(64)),
                NetGuardTransportTuple(local, peer))
            val payload = byteArrayOf(1, 2, 3)
            val outbound = NetGuardTransportTuple(NetGuardLocalEndpoint(peer.address, peer.port),
                peer.copy(address = local.address, port = local.port))
            val packet = checkNotNull(NetGuardUdpPacket.reply(outbound, payload, 1500))
            val socket = checkNotNull(NetGuardUdpTransport.open(peer, 200, { true }) { true })
            socket.use {
                val differentFlow = flow.copy(tuple = flow.tuple.copy(local = local.copy(port = 50_001)))
                assertFalse(NetGuardUdpTransport.sendPacket(socket, differentFlow, packet, packet.size, { true }))
                assertFalse(NetGuardUdpTransport.sendPacket(socket, flow, packet, packet.size - 1, { true }))
                val received = DatagramPacket(ByteArray(32), 32)
                assertThrows(SocketTimeoutException::class.java) { observer.receive(received) }
                assertTrue(NetGuardUdpTransport.sendPacket(socket, flow, packet, packet.size, { true }))
                observer.receive(received)
                assertArrayEquals(payload, received.data.copyOf(received.length))
            }
        }
    }

    @Test
    fun upstreamBindingFailureClosesProtectedSocketBeforeConnect() {
        var protected: DatagramSocket? = null
        val opened = NetGuardUdpTransport.open(destination, 200, { true }, protect = {
            protected = it
            true
        }, bindUpstream = {
            assertTrue(it === protected)
            assertFalse(it.isBound)
            assertFalse(it.isConnected)
            false
        })
        assertNull(opened)
        assertTrue(checkNotNull(protected).isClosed)
    }

    @Test
    fun rechecksAuthorizationAfterUpstreamBinding() {
        var authorized = true
        lateinit var bound: DatagramSocket
        val opened = NetGuardUdpTransport.open(destination, 200, { authorized }, protect = { true },
            bindUpstream = {
                bound = it
                authorized = false
                true
            })
        assertNull(opened)
        assertFalse(bound.isBound)
        assertTrue(bound.isClosed)
    }

    @Test
    fun protectsBeforeBindingAndConnectsToTheExactNumericPeer() {
        lateinit var raw: DatagramSocket
        val socket = checkNotNull(NetGuardUdpTransport.open(destination, 200, { true }) {
            assertFalse(it.isBound)
            assertFalse(it.isConnected)
            raw = it
            true
        })
        socket.use {
            assertTrue(raw.isConnected)
            assertEquals(destination.address, raw.inetAddress.hostAddress)
            assertEquals(destination.port, raw.port)
            assertEquals(200, raw.soTimeout)
        }
        assertTrue(raw.isClosed)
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
                val payload = byteArrayOf(4, 5, 6)
                assertTrue(NetGuardUdpTransport.send(it, target, payload, 0, payload.size) { true })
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
    fun replyRechecksAuthorizationUnderFlowLockAndClearsPacketBuffers() {
        val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        DatagramSocket(0, loopback).use { observer ->
            val remote = destination.copy(port = observer.localPort)
            val flow = NetGuardFlowKey(NetGuardAppIdentity(10_123, "org.example.udp", "a".repeat(64)),
                NetGuardTransportTuple(NetGuardLocalEndpoint("192.0.2.4", 50_000), remote))
            val payload = byteArrayOf(5, 7, 11)
            val socket = checkNotNull(NetGuardUdpTransport.open(remote, 1000, { true }) { true })
            socket.use {
                observer.soTimeout = 1000
                assertTrue(NetGuardUdpTransport.send(socket, remote, payload, 0, payload.size) { true })
                val outbound = DatagramPacket(ByteArray(16), 16)
                observer.receive(outbound)
                val port = outbound.port
                val lock = Any()
                var checks = 0
                lateinit var received: ByteArray
                observer.send(DatagramPacket(payload, payload.size, loopback, port))
                val denied = NetGuardUdpTransport.forwardReply(socket, flow, 16, 1500, lock,
                    approveReply = {
                        received = it
                        true
                    },
                    isAuthorized = {
                        assertTrue(Thread.holdsLock(lock))
                        ++checks == 1
                    },
                    write = { error("A revoked reply must not enter the tunnel") })
                assertEquals(NetGuardUdpTransport.ReplyResult.AUTHORIZATION_ENDED, denied)
                assertArrayEquals(ByteArray(payload.size), received)

                observer.send(DatagramPacket(payload, payload.size, loopback, port))
                lateinit var frame: ByteArray
                val written = NetGuardUdpTransport.forwardReply(socket, flow, 16, 1500, lock,
                    approveReply = { it.contentEquals(payload) },
                    isAuthorized = { Thread.holdsLock(lock) },
                    write = {
                        assertTrue(Thread.holdsLock(lock))
                        assertArrayEquals(payload, it.copyOfRange(it.size - payload.size, it.size))
                        frame = it
                    })
                assertEquals(NetGuardUdpTransport.ReplyResult.WRITTEN, written)
                assertArrayEquals(ByteArray(frame.size), frame)
            }
        }
    }

    @Test
    fun dropsOversizedRepliesInsteadOfReturningTheValidPrefix() {
        val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        DatagramSocket(0, loopback).use { peer ->
            lateinit var raw: DatagramSocket
            val socket = checkNotNull(NetGuardUdpTransport.open(destination.copy(port = peer.localPort), 1000, { true }) {
                raw = it
                true
            })
            socket.use {
                val payload = byteArrayOf(1, 2, 3)
                val oversized = payload + byteArrayOf(4, 5)
                peer.send(DatagramPacket(oversized, oversized.size, loopback, raw.localPort))
                assertNull(NetGuardUdpTransport.receive(socket, payload.size))
                peer.send(DatagramPacket(payload, payload.size, loopback, raw.localPort))
                assertArrayEquals(payload, NetGuardUdpTransport.receive(socket, payload.size))
                raw.disconnect()
                assertNull(NetGuardUdpTransport.receive(socket, payload.size))
                assertFalse(NetGuardUdpTransport.send(socket, destination.copy(port = peer.localPort),
                    payload, 0, payload.size) { true })
            }
        }
    }
}
