package com.bobsome1.watchdawg.sensor

import java.net.DatagramSocket
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NetGuardUdpTransportTest {
    private val destination = NetGuardDestination(4, "127.0.0.1", 17, 5300)

    @Test
    fun protectsBeforeBindingAndConnectsToTheExactNumericPeer() {
        val socket = checkNotNull(NetGuardUdpTransport.open(destination, 200) {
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
        assertNull(NetGuardUdpTransport.open(destination, 200) {
            refused = it
            false
        })
        assertTrue(refused.isClosed)
        assertNull(NetGuardUdpTransport.open(destination.copy(address = "localhost"), 200) {
            error("Hostnames must never reach the transport")
        })
    }
}
