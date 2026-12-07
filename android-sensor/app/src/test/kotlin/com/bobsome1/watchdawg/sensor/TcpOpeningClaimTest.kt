package com.bobsome1.watchdawg.sensor

import com.bobsome1.watchdawg.netguard.AuthenticatedSocksPeer
import com.bobsome1.watchdawg.netguard.TcpOpeningClaim
import java.io.DataInputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class TcpOpeningClaimTest {
    @Test
    fun listenerRetriesAfterRejectedCredentialsAndPeer() {
        val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        val endpoint = InetSocketAddress(loopback, 5310)
        val claim = TcpOpeningClaim()
        assertTrue(claim.acceptsPacket(InetSocketAddress(loopback, 50001), endpoint, true, 10))
        val password = "synthetic-test-token".toByteArray(Charsets.US_ASCII)
        ServerSocket(0, 1, loopback).use { listener ->
            val accepted = FutureTask {
                AuthenticatedSocksPeer.acceptConnect(listener, password, 1000,
                    { !listener.isClosed }, { true }, { claim.claim(it) != null })
            }
            Thread(accepted, "tcp-opening-test").start()
            proxyRequest(listener, "wrong-token".toByteArray(), endpoint.port, expectAuthentication = false)
            proxyRequest(listener, password, endpoint.port + 1)
            proxyRequest(listener, password, endpoint.port)
            checkNotNull(accepted.get(2, TimeUnit.SECONDS)).use {
                assertTrue(it.isConnected)
                assertNull(claim.claim(endpoint))
            }
        }
    }

    private fun proxyRequest(listener: ServerSocket, password: ByteArray, port: Int,
        expectAuthentication: Boolean = true) {
        Socket(listener.inetAddress, listener.localPort).use { socket ->
            socket.soTimeout = 2000
            val output = socket.getOutputStream()
            val input = DataInputStream(socket.getInputStream())
            val username = AuthenticatedSocksPeer.USERNAME.toByteArray(Charsets.US_ASCII)
            output.write(byteArrayOf(5, 1, 2))
            assertEquals(0x0502, input.readUnsignedShort())
            output.write(byteArrayOf(1, username.size.toByte()) + username +
                byteArrayOf(password.size.toByte()) + password)
            if (!expectAuthentication) {
                assertEquals(-1, input.read())
                return
            }
            assertEquals(0x0100, input.readUnsignedShort())
            output.write(byteArrayOf(5, 1, 0, 1, 127, 0, 0, 1, (port ushr 8).toByte(), port.toByte()))
        }
    }

    @Test
    fun proxyClaimsOnlyTheAuthorizedPeerAndOnlyOnce() {
        val client = InetSocketAddress(InetAddress.getLoopbackAddress(), 50001)
        val peer = InetSocketAddress(InetAddress.getLoopbackAddress(), 5310)
        val other = InetSocketAddress(InetAddress.getLoopbackAddress(), 5311)
        val claim = TcpOpeningClaim()

        assertFalse(claim.acceptsPacket(client, peer, false, 10))
        assertNull(claim.claim(peer))
        assertTrue(claim.acceptsPacket(client, peer, true, 10))
        assertTrue(claim.acceptsPacket(client, peer, true, 10))
        assertFalse(claim.acceptsPacket(client, peer, true, 11))
        assertFalse(claim.acceptsPacket(client, other, false, 11))
        assertNull(claim.claim(other))
        assertSame(claim.current(), checkNotNull(claim.claim(peer)))
        assertNull(claim.claim(peer))
        assertTrue(claim.acceptsPacket(client, peer, false, 11))
    }
}
