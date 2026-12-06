package com.bobsome1.watchdawg.sensor

import android.app.ActivityManager
import android.app.KeyguardManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.Process
import android.os.SystemClock
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketException
import java.net.SocketTimeoutException
import java.nio.ByteBuffer

/** Debug-only probe that can send fixed synthetic test bytes to the emulator host. */
class NetGuardProbeService : VpnService() {
    @Volatile private var tunnel: ParcelFileDescriptor? = null
    private var reader: Thread? = null
    private var policy: NetGuardPolicy? = null
    private var decisionOnlyRules = emptyList<NetGuardRule>()
    private val relayLock = Any()
    private var relayEnabled = false
    private var relayUsesLease = false
    private val outbound = NetGuardFlowTable<DatagramSocket>(MAX_RELAY_FLOWS, RELAY_IDLE_MILLIS,
        SystemClock::elapsedRealtime)
    private var relayApp: NetGuardAppIdentity? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == STOP || Build.HARDWARE !in setOf("ranchu", "goldfish")) {
            stopProbe()
            stopSelf(startId)
            return START_NOT_STICKY
        }
        if (intent?.action == REVOKE_RELAY) {
            closeRelay()
            return START_NOT_STICKY
        }
        if (intent?.action == START_RELAY_LEASE) {
            startFixtureLease(intent.getIntExtra(LOCAL_PORT, 0), intent.getIntExtra(PEER_PORT, 0))
            return START_NOT_STICKY
        }
        if (intent?.action == REVOKE_FIXTURE_FLOW) {
            revokeFixtureFlow(intent.getIntExtra(LOCAL_PORT, 0))
            return START_NOT_STICKY
        }
        if (tunnel != null) return START_NOT_STICKY

        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(CHANNEL, "NetGuard authorization test", NotificationManager.IMPORTANCE_LOW),
        )
        startForeground(1, Notification.Builder(this, CHANNEL)
            .setContentTitle("NetGuard authorization test")
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .build())
        val connectivity = getSystemService(ConnectivityManager::class.java)
        val keyguard = getSystemService(KeyguardManager::class.java)
        val identity = AndroidNetGuardIdentitySource(connectivity, packageManager)
        val policy = NetGuardPolicy(SystemClock::elapsedRealtime)
        try {
            this.policy = policy
            val ownApp = checkNotNull(identity.identityForUid(Process.myUid()))
            relayApp = ownApp
            decisionOnlyRules = listOf(
                NetGuardRule(ownApp, NetGuardDestination(4, IPV4, 17, ALLOWED_PORT), allowInBackground = true),
                NetGuardRule(ownApp, NetGuardDestination(6, IPV6, 17, ALLOWED_PORT), allowInBackground = true),
            )
            policy.replaceRules(decisionOnlyRules +
                listOf(
                    NetGuardRule(ownApp, relayDestination, allowInBackground = true),
                    NetGuardRule(ownApp, NetGuardDestination(6, RELAY_IPV6, 17, DNS_PORT), allowInBackground = true),
                ),
            )
            val descriptor = checkNotNull(Builder()
                .setSession("NetGuard authorization test")
                .setMtu(1500)
                .addAddress("198.18.0.1", 32)
                .addAddress("fd00::1", 128)
                .addAllowedApplication(packageName)
                .addRoute(IPV4, 32)
                .addRoute(IPV6, 128)
                .addRoute(RELAY_HOST, 32)
                .addRoute(RELAY_IPV6, 128)
                .establish())
            tunnel = descriptor
            synchronized(relayLock) {
                relayEnabled = true
                relaySent = false
                relayRevoked = false
                relayLeaseStarted = false
                relayExpired = false
                relayFlowRevoked = false
                relayFlowRevoked = false
            }
            val gate = NetGuardPacketGate(identity, policy,
                isVpnReady = {
                    val active = connectivity.activeNetwork
                    tunnel === descriptor && active != null &&
                        connectivity.getNetworkCapabilities(active)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
                },
                isDeviceUnlocked = { !keyguard.isDeviceLocked },
                isForeground = { it.uid == Process.myUid() && isOwnAppForeground() },
            )
            reader = Thread({ readPackets(descriptor, gate) }, "netguard-authorization-test").also { it.start() }
        } catch (_: Exception) {
            stopProbe()
            stopSelf(startId)
        }
        return START_NOT_STICKY
    }

    private fun readPackets(descriptor: ParcelFileDescriptor, gate: NetGuardPacketGate) {
        val frame = ByteArray(1500)
        val poll = StructPollfd().apply {
            fd = descriptor.fileDescriptor
            events = OsConstants.POLLIN.toShort()
        }
        try {
            while (tunnel === descriptor) {
                val available = Os.poll(arrayOf(poll), 250)
                synchronized(relayLock) {
                    if (!gate.mayKeepFlows()) outbound.retireWhere { true }
                    outbound.reapIdle()
                    expireRelayIfNeeded()
                }
                if (available == 0) continue
                if (tunnel !== descriptor) return
                if (poll.revents.toInt() and OsConstants.POLLIN == 0) break
                val length = Os.read(poll.fd, frame, 0, frame.size)
                if (length <= 0) continue
                val assessment = gate.inspect(frame, length)
                lastDecision = assessment.decision.reason.name
                val flow = assessment.flow
                if (flow != null) {
                    relayProbe(descriptor, gate, frame, length, flow)
                } else if (assessment.tuple != null) {
                    synchronized(relayLock) { outbound.retireWhere { it.tuple == assessment.tuple } }
                }
            }
        } catch (_: Exception) {
            // Descriptor closure and I/O failures end the debug probe.
        } finally {
            frame.fill(0)
            if (tunnel === descriptor) stopSelf()
        }
    }

    private fun relayProbe(descriptor: ParcelFileDescriptor, gate: NetGuardPacketGate, frame: ByteArray, length: Int,
        flow: NetGuardFlowKey) {
        val remote = flow.tuple.remote
        if (remote.protocolNumber != 17) return
        val ipv6 = remote.ipVersion == 6
        if (remote.address != (if (ipv6) relayIpv6HostAddress else RELAY_HOST) ||
            remote.port != (if (ipv6) DNS_PORT else RELAY_PORT)
        ) return
        val udpPayloadOffset = if (ipv6) 48 else 28
        if (ipv6 && !NetGuardDnsPolicy.permitsQuery(frame, udpPayloadOffset, length - udpPayloadOffset, DNS_NAMES)) {
            lastDecision = "DNS_QUERY_DENIED"
            return
        }
        val payload = frame.copyOfRange(udpPayloadOffset, length)
        if ((if (ipv6) IPV6_DNS_PROBES else RELAY_PROBES).none { payload.contentEquals(it) }) return
        val socket = synchronized(relayLock) {
            expireRelayIfNeeded()
            if (!relayEnabled || gate.inspect(frame, length).flow != flow) return
            val protectedSocket = outbound.acquire(flow) {
                DatagramSocket().also {
                    try {
                        check(protect(it)) { "Could not protect fixture socket" }
                        it.connect(if (ipv6) ipv6Loopback else ipv4Host, RELAY_PORT)
                        it.soTimeout = 350
                    } catch (error: Exception) {
                        it.close()
                        throw error
                    }
                }
            } ?: return
            protectedSocket.send(DatagramPacket(payload, payload.size))
            relaySent = true
            protectedSocket
        }
        val reply = DatagramPacket(ByteArray(64), 64)
        try {
            socket.receive(reply)
        } catch (_: SocketTimeoutException) {
            return
        } catch (error: SocketException) {
            if (socket.isClosed) return
            throw error
        }
        val expectedReply = when {
            ipv6 -> DNS_RESPONSE
            payload.contentEquals(LEASE_PROBE) -> LEASE_RETURN_PROBE
            payload.contentEquals(PEER_PROBE) -> PEER_RETURN_PROBE
            payload.contentEquals(SURVIVOR_PROBE) -> SURVIVOR_RETURN_PROBE
            else -> RETURN_PROBE
        }
        if (!expectedReply.contentEquals(reply.data.copyOf(reply.length))) return

        synchronized(relayLock) {
            expireRelayIfNeeded()
            if (!relayEnabled || tunnel !== descriptor || !outbound.isCurrent(flow, socket) ||
                gate.inspect(frame, length).flow != flow
            ) return
            val response = buildUdpReply(frame, expectedReply, ipv6)
            check(Os.write(descriptor.fileDescriptor, response, 0, response.size) == response.size)
        }
    }

    private fun isOwnAppForeground(): Boolean {
        val state = ActivityManager.RunningAppProcessInfo()
        ActivityManager.getMyMemoryState(state)
        return state.importance == ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND
    }

    private fun startFixtureLease(primaryPort: Int, peerPort: Int) = synchronized(relayLock) {
        val probePolicy = policy ?: return@synchronized
        val identity = relayApp ?: return@synchronized
        if (relayEnabled || tunnel == null || primaryPort == peerPort) return@synchronized
        val connectivity = getSystemService(ConnectivityManager::class.java)
        val active = connectivity.activeNetwork ?: return@synchronized
        val vpnReady = connectivity.getNetworkCapabilities(active)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        // The debug test supplies the authentication decision. The production owner gate is separate.
        relayUsesLease = listOf(primaryPort, peerPort).all { port ->
            probePolicy.authorizeTemporarily(
                identity, relayDestination, LEASE_MILLIS,
                ownerAuthenticated = true,
                deviceUnlocked = !getSystemService(KeyguardManager::class.java).isDeviceLocked,
                appForeground = isOwnAppForeground(),
                vpnReady = vpnReady,
                localEndpoint = NetGuardLocalEndpoint(RELAY_SOURCE, port),
            )
        }
        if (!relayUsesLease) probePolicy.revokeAllTemporaryAuthorizations()
        relaySent = false
        relayExpired = false
        relayEnabled = relayUsesLease
        relayLeaseStarted = relayUsesLease
    }

    /** Caller holds relayLock, so socket closure and test sends cannot overlap. */
    private fun expireRelayIfNeeded() {
        if (!relayUsesLease) return
        if (!isOwnAppForeground()) policy?.revokeAllTemporaryAuthorizations()
        outbound.retireWhere { !hasFlowLease(it) }
        if (policy?.activeTemporaryAuthorizationCount() != 0) return
        closeRelaySocket()
        relayExpired = true
    }

    private fun hasFlowLease(flow: NetGuardFlowKey): Boolean =
        policy?.hasTemporaryFlowAuthorization(flow.app, flow.tuple.remote, flow.tuple.local) == true

    private fun revokeFixtureFlow(port: Int) = synchronized(relayLock) {
        val app = relayApp ?: return@synchronized
        val local = NetGuardLocalEndpoint(RELAY_SOURCE, port)
        if (!relayUsesLease || policy?.revokeTemporaryFlow(app, relayDestination, local) != true) return@synchronized
        relayFlowRevoked = outbound.retireWhere {
            it.app == app && it.tuple.local == local && it.tuple.remote == relayDestination
        } == 1
    }

    private fun buildUdpReply(request: ByteArray, payload: ByteArray, ipv6: Boolean): ByteArray {
        val udpLength = 8 + payload.size
        val headerLength = if (ipv6) 40 else 20
        val addressOffset = if (ipv6) 8 else 12
        val addressLength = if (ipv6) 16 else 4
        val frame = ByteBuffer.allocate(headerLength + udpLength)
        if (ipv6) {
            frame.putInt(0x60000000).putShort(udpLength.toShort()).put(17).put(64)
        } else {
            frame.put(0x45).put(0).putShort(frame.capacity().toShort())
            frame.putShort(0).putShort(0x4000).put(64).put(17).putShort(0)
        }
        frame.put(request, addressOffset + addressLength, addressLength).put(request, addressOffset, addressLength)
        frame.put(request, headerLength + 2, 2).put(request, headerLength, 2)
            .putShort(udpLength.toShort()).putShort(0).put(payload)
        val bytes = frame.array()
        if (!ipv6) frame.putShort(10, checksum(bytes, 0, headerLength, 0).toShort())
        val pseudoSum = checksum(bytes, addressOffset, addressLength * 2, 17 + udpLength).inv() and 0xffff
        val udpChecksum = checksum(bytes, headerLength, udpLength, pseudoSum)
        frame.putShort(headerLength + 6, (if (udpChecksum == 0) 0xffff else udpChecksum).toShort())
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

    private fun closeRelay() {
        synchronized(relayLock) {
            policy?.replaceRules(decisionOnlyRules)
            closeRelaySocket()
            relayRevoked = true
        }
    }

    private fun closeRelaySocket() {
        relayEnabled = false
        relayUsesLease = false
        outbound.retireWhere { true }
    }

    private fun stopProbe() {
        val descriptor = tunnel
        tunnel = null
        closeRelay()
        runCatching { descriptor?.close() }
        val stopped = reader
        reader = null
        if (stopped != null && stopped !== Thread.currentThread()) {
            try {
                stopped.join(1000)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    override fun onRevoke() {
        stopProbe()
        stopSelf()
    }

    override fun onDestroy() {
        stopProbe()
        super.onDestroy()
    }

    companion object {
        const val STOP = "com.bobsome1.watchdawg.sensor.STOP_NETGUARD_PROBE"
        const val REVOKE_RELAY = "com.bobsome1.watchdawg.sensor.REVOKE_NETGUARD_RELAY"
        const val START_RELAY_LEASE = "com.bobsome1.watchdawg.sensor.START_NETGUARD_RELAY_LEASE"
        const val REVOKE_FIXTURE_FLOW = "com.bobsome1.watchdawg.sensor.REVOKE_NETGUARD_FIXTURE_FLOW"
        const val LOCAL_PORT = "local_port"
        const val PEER_PORT = "peer_port"
        const val IPV4 = "198.51.100.7"
        const val IPV6 = "2001:db8::7"
        const val ALLOWED_PORT = 5300
        const val RELAY_HOST = "10.0.2.2"
        const val RELAY_IPV6 = "2001:db8::8"
        const val DNS_PORT = 53
        const val RELAY_PORT = 51883
        private const val RELAY_SOURCE = "198.18.0.1"
        private val relayDestination = NetGuardDestination(4, RELAY_HOST, 17, RELAY_PORT)
        private val relayIpv6HostAddress = checkNotNull(NetGuardIpLiteral.parse(RELAY_IPV6, 6)).hostAddress
        private val ipv4Host = InetAddress.getByAddress(byteArrayOf(10, 0, 2, 2))
        private val ipv6Loopback = InetAddress.getByAddress(ByteArray(16).apply { this[15] = 1 })
        private const val CHANNEL = "netguard-authorization-test"
        private const val LEASE_MILLIS = 5500L
        private const val MAX_RELAY_FLOWS = 2
        private const val RELAY_IDLE_MILLIS = 15_000L
        private val ALLOWED_PROBE = "NETGUARD-FORWARDED".encodeToByteArray()
        private val REVOKED_PROBE = "NETGUARD-REVOKED".encodeToByteArray()
        private val RETURN_PROBE = "NETGUARD-RETURN".encodeToByteArray()
        private val LEASE_PROBE = "NETGUARD-LEASE".encodeToByteArray()
        private val LEASE_RETURN_PROBE = "NETGUARD-LEASE-RETURN".encodeToByteArray()
        private val PEER_PROBE = "NETGUARD-LEASE-PEER".encodeToByteArray()
        private val PEER_RETURN_PROBE = "NETGUARD-PEER-RETURN".encodeToByteArray()
        private val SURVIVOR_PROBE = "NETGUARD-SURVIVOR".encodeToByteArray()
        private val SURVIVOR_RETURN_PROBE = "NETGUARD-SURVIVOR-RETURN".encodeToByteArray()
        private val DNS_NAMES = setOf("fixture.invalid")
        private val DNS_QUERY = byteArrayOf(0x4e, 0x47, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7) +
            "fixture".encodeToByteArray() + byteArrayOf(7) + "invalid".encodeToByteArray() + byteArrayOf(0, 0, 28, 0, 1)
        private val DNS_RESPONSE = DNS_QUERY.copyOf().apply {
            this[2] = 0x81.toByte()
            this[3] = 0x83.toByte()
        }
        private val IPV6_DNS_PROBES = listOf(DNS_QUERY, DNS_QUERY.copyOf().apply { this[1] = 0x48 })
        private val RELAY_PROBES = listOf(
            ALLOWED_PROBE, REVOKED_PROBE, LEASE_PROBE, PEER_PROBE, SURVIVOR_PROBE,
            "NETGUARD-FLOW-REVOKED".encodeToByteArray(),
            "NETGUARD-EXPIRED".encodeToByteArray(), "NETGUARD-EXPIRED-PEER".encodeToByteArray(),
        )
        @JvmField @Volatile var lastDecision: String? = null
        @JvmField @Volatile var relaySent = false
        @JvmField @Volatile var relayRevoked = false
        @JvmField @Volatile var relayLeaseStarted = false
        @JvmField @Volatile var relayExpired = false
        @JvmField @Volatile var relayFlowRevoked = false
    }
}
