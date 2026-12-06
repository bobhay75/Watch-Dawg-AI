package com.bobsome1.watchdawg.sensor

import com.bobsome1.watchdawg.netguard.ProtectedTcpConnector
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class ProtectedTcpConnectorTest {
    @Test
    fun upstreamBindingFailureOrRevocationReachesNoPeer() {
        val loopback = InetAddress.getLoopbackAddress()
        ServerSocket(0, 1, loopback).use { observer ->
            observer.soTimeout = 200
            val local = InetSocketAddress(loopback, 0)
            val peer = InetSocketAddress(loopback, observer.localPort)
            for (bindingSucceeds in listOf(false, true)) {
                var authorized = true
                var protected = false
                var attemptedBinding = false
                Socket().use { client ->
                    assertThrows(IOException::class.java) {
                        ProtectedTcpConnector.connect(client, local, peer, 1000, { authorized }, {
                            protected = true
                            true
                        }, {
                            assertTrue(protected)
                            assertTrue(it.isBound)
                            assertFalse(it.isConnected)
                            attemptedBinding = true
                            if (bindingSucceeds) authorized = false
                            bindingSucceeds
                        })
                    }
                    assertTrue(attemptedBinding)
                    assertTrue(client.isClosed)
                    assertThrows(SocketTimeoutException::class.java) { observer.accept().close() }
                }
            }
        }
    }

    @Test
    fun connectedStreamWritesOnlyTheAuthorizedSliceToItsExpectedPeer() {
        val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        ServerSocket(0, 1, loopback).use { observer ->
            val peer = InetSocketAddress(loopback, observer.localPort)
            val wrongPeer = InetSocketAddress(loopback, if (peer.port == 65535) 65534 else peer.port + 1)
            Socket().use { client ->
                ProtectedTcpConnector.connect(client, InetSocketAddress(loopback, 0), peer, 1_000, { true }) { true }
                observer.accept().use { received ->
                    val payload = byteArrayOf(9, 1, 2, 8)
                    received.soTimeout = 150
                    assertFalse(ProtectedTcpConnector.write(client, peer, payload, 1, 2) { false })
                    assertFalse(ProtectedTcpConnector.write(client, wrongPeer, payload, 1, 2) { true })
                    assertThrows(SocketTimeoutException::class.java) { received.getInputStream().read() }
                    assertTrue(ProtectedTcpConnector.write(client, peer, payload, 1, 2) { true })
                    received.soTimeout = 1_000
                    assertEquals(1, received.getInputStream().read())
                    assertEquals(2, received.getInputStream().read())
                }
            }
        }
    }

    @Test
    fun bindsBeforeProtectionAndConnectsOnlyToTheNumericPeer() {
        for (address in listOf("127.0.0.1", "::1")) {
            val loopback = InetAddress.getByName(address)
            ServerSocket(0, 1, loopback).use { observer ->
                observer.soTimeout = 1000
                val local = InetSocketAddress(loopback, 0)
                val peer = InetSocketAddress(loopback, observer.localPort)
                Socket().use {
                    ProtectedTcpConnector.connect(it, local, peer, 1000, { true }) { socket ->
                        assertTrue(socket.isBound)
                        assertFalse(socket.isConnected)
                        true
                    }
                    assertEquals(peer, it.remoteSocketAddress)
                    observer.accept().use { inbound -> assertEquals(it.localPort, inbound.port) }
                }
            }
        }
    }

    @Test
    fun revocationDuringProtectionClosesTheSocketBeforeConnect() {
        val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        ServerSocket(0, 1, loopback).use { observer ->
            observer.soTimeout = 200
            var authorized = true
            Socket().use { socket ->
                assertThrows(IOException::class.java) {
                    ProtectedTcpConnector.connect(socket, InetSocketAddress(loopback, 0),
                        InetSocketAddress(loopback, observer.localPort), 1000, { authorized }) {
                        authorized = false
                        true
                    }
                }
                assertTrue(socket.isClosed)
                assertThrows(SocketTimeoutException::class.java) { observer.accept().close() }
            }
        }
    }

    @Test
    fun deniedProtectionSendsNoConnectionToThePeer() {
        val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        ServerSocket(0, 1, loopback).use { observer ->
            observer.soTimeout = 200
            Socket().use { socket ->
                assertThrows(IOException::class.java) {
                    ProtectedTcpConnector.connect(socket, InetSocketAddress(loopback, 0),
                        InetSocketAddress(loopback, observer.localPort), 1000, { true }) { false }
                }
                assertThrows(SocketTimeoutException::class.java) { observer.accept().close() }
            }
        }
    }
}
