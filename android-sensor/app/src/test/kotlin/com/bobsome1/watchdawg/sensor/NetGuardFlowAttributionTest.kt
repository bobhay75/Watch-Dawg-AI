package com.bobsome1.watchdawg.sensor

import android.os.Process
import java.net.InetSocketAddress
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class NetGuardFlowAttributionTest {
    @Test
    fun usesSystemOwnerLookupForExactOriginalSocketTuple() {
        val source = FakeSource(uid = 10_123, identity = app)

        val result = NetGuardFlowAttribution.resolve(metadata(), source)

        assertEquals(NetGuardAttributionState.ATTRIBUTED, result.state)
        assertEquals(app, result.app)
        assertEquals(6, source.tuple?.protocol)
        assertEquals(InetSocketAddress("192.0.2.4", 50_000), source.tuple?.local)
        assertEquals(InetSocketAddress("198.51.100.2", 443), source.tuple?.remote)
    }

    @Test
    fun attributesIpv6UdpTupleWithoutResolvingNames() {
        val source = FakeSource()
        val ipv6 = metadata().copy(
            ipVersion = 6,
            sourceAddress = "2001:db8::1",
            destinationAddress = "2001:db8::7",
            protocolNumber = 17,
            sourcePort = 53_000,
            destinationPort = 53,
        )

        val result = NetGuardFlowAttribution.resolve(ipv6, source)

        assertEquals(NetGuardAttributionState.ATTRIBUTED, result.state)
        assertEquals(17, source.tuple?.protocol)
        assertEquals(InetSocketAddress("2001:db8::1", 53_000), source.tuple?.local)
        assertEquals(InetSocketAddress("2001:db8::7", 53), source.tuple?.remote)
    }

    @Test
    fun refusesUnsupportedPlatformMalformedAndFragmentedPackets() {
        assertEquals(
            NetGuardAttributionState.UNSUPPORTED_PLATFORM,
            NetGuardFlowAttribution.resolve(metadata(), FakeSource(sdkInt = 28)).state,
        )
        assertEquals(
            NetGuardAttributionState.UNSUPPORTED_PACKET,
            NetGuardFlowAttribution.resolve(null, FakeSource()).state,
        )
        assertEquals(
            NetGuardAttributionState.UNSUPPORTED_PACKET,
            NetGuardFlowAttribution.resolve(metadata().copy(fragmented = true), FakeSource()).state,
        )
        assertEquals(
            NetGuardAttributionState.UNSUPPORTED_PACKET,
            NetGuardFlowAttribution.resolve(metadata().copy(destinationPort = null), FakeSource()).state,
        )
        assertEquals(
            NetGuardAttributionState.UNSUPPORTED_PACKET,
            NetGuardFlowAttribution.resolve(metadata().copy(sourceAddress = "not-an-ip.example"), FakeSource()).state,
        )
    }

    @Test
    fun numericLookalikesNeverReachTheOwnerLookup() {
        listOf(
            metadata().copy(sourceAddress = "127.1"),
            metadata().copy(ipVersion = 6, sourceAddress = "cafe", destinationAddress = "2001:db8::7"),
        ).forEach { invalid ->
            val source = FakeSource()
            assertEquals(NetGuardAttributionState.UNSUPPORTED_PACKET,
                NetGuardFlowAttribution.resolve(invalid, source).state)
            assertNull(source.tuple)
        }
    }

    @Test
    fun refusesUnknownOrAmbiguousPackageOwnership() {
        assertEquals(
            NetGuardAttributionState.OWNER_NOT_FOUND,
            NetGuardFlowAttribution.resolve(metadata(), FakeSource(uid = Process.INVALID_UID)).state,
        )
        assertEquals(
            NetGuardAttributionState.SHARED_UID_AMBIGUOUS,
            NetGuardFlowAttribution.resolve(metadata(), FakeSource(ambiguous = true)).state,
        )
        val result = NetGuardFlowAttribution.resolve(metadata(), FakeSource(identity = null))
        assertEquals(NetGuardAttributionState.PACKAGE_IDENTITY_UNAVAILABLE, result.state)
        assertNull(result.app)
    }

    @Test
    fun refusesIdentityThatDoesNotMatchOsReportedUid() {
        val result = NetGuardFlowAttribution.resolve(metadata(), FakeSource(uid = 10_999, identity = app))
        assertEquals(NetGuardAttributionState.PACKAGE_IDENTITY_UNAVAILABLE, result.state)
        assertNull(result.app)
    }

    @Test
    fun exceptionsFromSystemLookupFailClosed() {
        val result = NetGuardFlowAttribution.resolve(metadata(), FakeSource(fail = true))
        assertEquals(NetGuardAttributionState.ERROR, result.state)
        assertNull(result.app)
    }

    private fun metadata() = IpPacketParser.Metadata(
        ipVersion = 4,
        sourceAddress = "192.0.2.4",
        destinationAddress = "198.51.100.2",
        protocolNumber = 6,
        sourcePort = 50_000,
        destinationPort = 443,
        fragmented = false,
        nonInitialFragment = false,
        packetLength = 40,
    )

    private class FakeSource(
        override val sdkInt: Int = 35,
        private val uid: Int = 10_123,
        private val identity: NetGuardAppIdentity? = app,
        private val ambiguous: Boolean = false,
        private val fail: Boolean = false,
    ) : NetGuardIdentitySource {
        var tuple: NetGuardSocketTuple? = null

        override fun ownerUid(tuple: NetGuardSocketTuple): Int {
            if (fail) throw SecurityException("VPN not active")
            this.tuple = tuple
            return uid
        }

        override fun identityForUid(uid: Int): NetGuardAppIdentity? = identity
        override fun hasAmbiguousUid(uid: Int): Boolean = ambiguous
    }

    companion object {
        private val app = NetGuardAppIdentity(10_123, "org.example.app", "a".repeat(64))
    }
}
