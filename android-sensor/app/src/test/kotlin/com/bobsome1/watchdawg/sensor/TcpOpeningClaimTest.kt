package com.bobsome1.watchdawg.sensor

import com.bobsome1.watchdawg.netguard.TcpOpeningClaim
import java.net.InetAddress
import java.net.InetSocketAddress
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class TcpOpeningClaimTest {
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
