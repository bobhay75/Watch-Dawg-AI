package com.bobsome1.watchdawg.sensor

import android.app.ActivityManager
import android.app.KeyguardManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.RouteInfo
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.Process
import android.os.SystemClock
import com.bobsome1.watchdawg.netguard.AndroidUpstreamRoute
import java.io.File
import java.io.IOException
import java.net.SocketTimeoutException
import java.nio.file.Files
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec

/** Debug-only probe that can send fixed synthetic test bytes to the emulator host. */
class NetGuardProbeService : VpnService() {
    @Volatile private var tunnel: ParcelFileDescriptor? = null
    private var reader: Thread? = null
    private var upstreamCallback: ConnectivityManager.NetworkCallback? = null
    private var policy: NetGuardPolicy? = null
    private var fixtureSigningKey: KeyPair? = null
    private var fixturePolicyDirectory: File? = null
    private var fixturePolicyStore: NetGuardPolicyStore? = null
    private var fixturePolicyRevision = 0L
    @Volatile private var fixturePolicyReady = false
    private var decisionOnlyRules = emptyList<NetGuardRule>()
    private val relayLock = Any()
    private val relayIpv4Upstreams = linkedMapOf<Network, Set<RouteInfo>>()
    private var relayEnabled = false
    private var relayUsesLease = false
    private val outbound = NetGuardFlowTable<NetGuardUdpTransport.ProtectedSocket>(MAX_RELAY_FLOWS, RELAY_IDLE_MILLIS,
        SystemClock::elapsedRealtime)
    private var relayApp: NetGuardAppIdentity? = null
    private val screenOffReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action != Intent.ACTION_SCREEN_OFF) return
            synchronized(relayLock) {
                policy?.revokeAllTemporaryAuthorizations()
                outbound.retireWhere { true }
                expireRelayIfNeeded()
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        val filter = IntentFilter(Intent.ACTION_SCREEN_OFF)
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(screenOffReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            registerReceiver(screenOffReceiver, filter)
        }
    }

    private fun isDeviceAvailable(): Boolean =
        getSystemService(PowerManager::class.java).isInteractive &&
            !getSystemService(KeyguardManager::class.java).isDeviceLocked

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == STOP || Build.HARDWARE !in setOf("ranchu", "goldfish")) {
            stopProbe()
            stopSelf(startId)
            return START_NOT_STICKY
        }
        if (intent?.action == REVOKE_RELAY || intent?.action == REVOKE_WITH_BAD_SIGNATURE) {
            closeRelay(intent.action == REVOKE_WITH_BAD_SIGNATURE)
            return START_NOT_STICKY
        }
        if (intent?.action == START_RELAY_LEASE) {
            startFixtureLease(intent.getIntExtra(LOCAL_PORT, 0), intent.getIntExtra(PEER_PORT, 0))
            return START_NOT_STICKY
        }
        if (intent?.action == START_DNS_LEASE) {
            authorizeFixtureDns(intent.getIntExtra(LOCAL_PORT, 0))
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
        val identity = AndroidNetGuardIdentitySource(connectivity, packageManager)
        try {
            val keys = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
                .generateKeyPair()
            fixtureSigningKey = keys
            fixturePolicyRevision = 0L
            val directory = Files.createTempDirectory(cacheDir.toPath(), "netguard-fixture-policy-").toFile()
            fixturePolicyDirectory = directory
            val fixtureContext = object : ContextWrapper(this) {
                override fun getNoBackupFilesDir(): File = directory
            }
            val trust = NetGuardPolicyTrust(fixtureContext)
            val signer = NetGuardPolicyTrust.Enrollment(keys.public as ECPublicKey, minimumRevision = 1L)
            trust.enroll(signer)
            val ownApp = checkNotNull(identity.identityForUid(Process.myUid()))
            relayApp = ownApp
            decisionOnlyRules = listOf(
                NetGuardRule(ownApp, NetGuardDestination(4, IPV4, 17, ALLOWED_PORT), allowInBackground = true),
                NetGuardRule(ownApp, NetGuardDestination(6, IPV6, 17, ALLOWED_PORT), allowInBackground = true),
            )
            val standingRules = decisionOnlyRules +
                listOf(
                    NetGuardRule(ownApp, relayDestination, allowInBackground = true),
                    NetGuardRule(ownApp, relayIpv4Resolver,
                        dnsNames = setOf("fixture.invalid"), requireDnsLease = true),
                    NetGuardRule(ownApp, NetGuardDestination(6, RELAY_IPV6, 17, DNS_PORT),
                        allowInBackground = true, dnsNames = setOf("fixture.invalid")),
                )
            val payload = NetGuardPolicy.signedPayload(1L, standingRules)
            val signature = Signature.getInstance("SHA256withECDSA").apply {
                initSign(keys.private)
                update(payload)
            }.sign()
            val review = checkNotNull(trust.reviewPolicy(signer, payload, signature))
            fixturePolicyRevision = checkNotNull(trust.importPolicy(review, payload, signature))
            val plan = checkNotNull(trust.reviewVpnPlan(identity)?.second)
            check(VpnService.prepare(this) == null)
            val restoredStore = checkNotNull(trust.loadReviewedVpnStore(plan, identity))
            val policy = checkNotNull(restoredStore.verifiedPolicy())
            check(policy.acceptedSignedRevision() == fixturePolicyRevision)
            this.policy = policy
            fixturePolicyStore = restoredStore
            restoredPolicyRevision = policy.acceptedSignedRevision()
            fixturePolicyReady = true
            val scope = plan.scope
            val builder = Builder()
                .setSession("NetGuard authorization test")
                .setMtu(RELAY_MTU)
                .addAddress("198.18.0.1", 32)
                .addAddress("fd00::1", 128)
            scope.packages.forEach(builder::addAllowedApplication)
            scope.routes.forEach { builder.addRoute(it.address, it.prefixLength) }
            val descriptor = checkNotNull(builder.establish())
            tunnel = descriptor
            synchronized(relayLock) {
                relayEnabled = true
                relaySent = false
                relayStage = "ready"
                relayOutboundPayloadBytes = 0
                relayOversizedReplyDropped = false
                relayMismatchedDnsReplyDropped = false
                relayRevoked = false
                relayPolicyUpdateRejected = false
                relayUpstreamArrivals = 0
                relayLeaseStarted = false
                dnsLeaseGranted = false
                relayExpired = false
                relayFlowRevoked = false
                relayIdleFlowRetired = false
            }
            val gate = NetGuardPacketGate(identity, policy,
                isVpnReady = {
                    fixturePolicyReady && tunnel === descriptor &&
                        AndroidVpnPosture.read(connectivity) == AndroidVpnPosture.VPN
                },
                isDeviceUnlocked = ::isDeviceAvailable,
                isForeground = { it.uid == Process.myUid() && isOwnAppForeground() },
            )
            observeUpstreamChanges(connectivity)
            reader = Thread({ readPackets(descriptor, gate, policy) }, "netguard-authorization-test").also { it.start() }
        } catch (_: Exception) {
            stopProbe()
            stopSelf(startId)
        }
        return START_NOT_STICKY
    }

    private fun observeUpstreamChanges(connectivity: ConnectivityManager) {
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val callback = object : ConnectivityManager.NetworkCallback() {
            private val usable = mutableMapOf<Network, Boolean>()

            override fun onAvailable(network: Network) = updateCurrentUpstream {
                revokeUpstreamFlows(arrival = true)
            }

            override fun onLost(network: Network) = updateCurrentUpstream {
                usable.remove(network)
                relayIpv4Upstreams.remove(network)
                revokeUpstreamFlows(arrival = false)
            }

            override fun onLinkPropertiesChanged(network: Network, links: LinkProperties) = updateCurrentUpstream {
                val routes = AndroidUpstreamRoute.matchingRoutes(links, relayIpv4HostAddress)
                val previous = if (routes.isEmpty()) relayIpv4Upstreams.remove(network)
                    else relayIpv4Upstreams.put(network, routes)
                if (previous.orEmpty() != routes) revokeUpstreamFlows(arrival = false)
            }

            override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) = updateCurrentUpstream {
                val currentlyUsable = AndroidUpstreamRoute.isUsableNetwork(capabilities) &&
                    capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                val previous = usable.put(network, currentlyUsable)
                if (previous != null && previous != currentlyUsable) revokeUpstreamFlows(arrival = false)
            }

            private fun updateCurrentUpstream(update: () -> Unit) {
                synchronized(relayLock) {
                    if (upstreamCallback === this) update()
                }
            }

            private fun revokeUpstreamFlows(arrival: Boolean) {
                val hadActiveLease = relayUsesLease && (policy?.activeTemporaryAuthorizationCount() ?: 0) > 0
                policy?.revokeAllTemporaryAuthorizations()
                outbound.retireWhere { true }
                expireRelayIfNeeded()
                if (arrival) relayUpstreamArrivals++
                else if (hadActiveLease) relayUpstreamLeaseRevoked = true
            }
        }
        connectivity.registerNetworkCallback(request, callback, Handler(Looper.getMainLooper()))
        synchronized(relayLock) { upstreamCallback = callback }
    }

    private fun readPackets(descriptor: ParcelFileDescriptor, gate: NetGuardPacketGate, policy: NetGuardPolicy) {
        var lastIdleCheck = SystemClock.elapsedRealtime()
        try {
            AndroidNetGuardTun.readFrames(descriptor.fileDescriptor, RELAY_MTU, { tunnel === descriptor }, maintain = {
                val now = SystemClock.elapsedRealtime()
                synchronized(relayLock) {
                    if (!gate.mayKeepFlows()) {
                        outbound.retireWhere { true }
                    } else if (now - lastIdleCheck >= 250) {
                        lastIdleCheck = now
                        if (outbound.retireWhere {
                                !policy.isCurrentFlow(it) || ((relayUsesLease || it.tuple.remote == relayIpv4Resolver) &&
                                    !gate.mayKeepTemporaryFlow(it))
                            } > 0
                        ) {
                            relayIdleFlowRetired = true
                        }
                    }
                    outbound.reapIdle()
                    expireRelayIfNeeded()
                }
            }) { frame, length ->
                val assessment = gate.inspect(frame, length)
                lastDecision = assessment.decision.reason.name
                val flow = assessment.flow
                val offset = assessment.udpPayloadOffset
                if (flow != null && offset != null) {
                    relayProbe(descriptor, gate, frame, length, flow, offset)
                } else if (flow == null && assessment.tuple != null) {
                    synchronized(relayLock) { outbound.retireWhere { it.tuple == assessment.tuple } }
                }
            }
        } catch (_: Exception) {
            // Descriptor closure and I/O failures end the debug probe.
        } finally {
            if (tunnel === descriptor) stopSelf()
        }
    }

    private fun relayProbe(descriptor: ParcelFileDescriptor, gate: NetGuardPacketGate, frame: ByteArray, length: Int,
        flow: NetGuardFlowKey, udpPayloadOffset: Int) {
        val remote = flow.tuple.remote
        if (remote.protocolNumber != 17) return
        val ipv6 = remote.ipVersion == 6
        val dns = remote.port == DNS_PORT
        if (remote.address != (if (ipv6) relayIpv6HostAddress else RELAY_HOST) ||
            (!dns && (ipv6 || remote.port != RELAY_PORT))
        ) return
        val payloadLength = length - udpPayloadOffset
        val candidates = when {
            ipv6 -> IPV6_DNS_PROBES
            dns -> IPV4_DNS_PROBES
            else -> RELAY_PROBES
        }
        val probe = candidates.firstOrNull { expected ->
            expected.size == payloadLength && expected.indices.all { frame[udpPayloadOffset + it] == expected[it] }
        } ?: return
        val (socket, isAuthorized) = synchronized(relayLock) {
            expireRelayIfNeeded()
            if (!relayEnabled || gate.inspect(frame, length).flow != flow) return
            val peer = if (ipv6) relayIpv6Peer else relayDestination
            // The IPv6 observer runs on device loopback. Only the host relay needs an Android upstream.
            val upstream = if (ipv6) null else relayIpv4Upstreams.entries.firstOrNull()?.let { it.key to it.value } ?: run {
                relayStage = "no upstream route"
                return
            }
            val authorized = { gate.inspect(frame, length).flow == flow &&
                (upstream == null || isCurrentRelayUpstream(upstream.first, upstream.second)) }
            val protectedSocket = try {
                outbound.acquire(flow) {
                    relayStage = "opening protected socket"
                    if (upstream == null) NetGuardUdpTransport.open(peer, 350, authorized, ::protect)
                    else NetGuardUdpTransport.open(peer, 350, authorized, ::protect) { candidate ->
                        relayStage = "binding upstream"
                        upstream.first.bindSocket(candidate)
                        relayStage = "upstream bound"
                        true
                    }
                }
            } catch (failure: IOException) {
                relayStage = "open failed: ${failure.javaClass.simpleName}"
                null
            } ?: return
            val sent = try {
                NetGuardUdpTransport.sendPacket(protectedSocket, flow, frame, length, authorized, peer)
            } catch (_: IOException) {
                false
            }
            if (!sent) {
                relayStage = "send denied or failed"
                outbound.retireWhere { it == flow }
                return
            }
            relayOutboundPayloadBytes += payloadLength
            relaySent = true
            relayStage = "sent"
            protectedSocket to authorized
        }
        val expectedReply = when {
            dns -> null
            probe === LEASE_PROBE -> LEASE_RETURN_PROBE
            probe === PEER_PROBE -> PEER_RETURN_PROBE
            probe === SURVIVOR_PROBE -> SURVIVOR_RETURN_PROBE
            else -> RETURN_PROBE
        }
        val reply = try {
            NetGuardUdpTransport.receive(socket, expectedReply?.size ?: 512) ?: run {
                relayOversizedReplyDropped = true
                return
            }
        } catch (_: SocketTimeoutException) {
            relayStage = "upstream reply timeout"
            return
        } catch (_: IOException) {
            relayStage = "upstream socket closed"
            synchronized(relayLock) {
                if (outbound.isCurrent(flow, socket)) outbound.retireWhere { it == flow }
            }
            return
        }
        try {
            val approvedReply = if (dns) {
                NetGuardDnsPolicy.matchesEmptyNegativeReply(frame, udpPayloadOffset, payloadLength, reply) ||
                    NetGuardDnsPolicy.matchesDirectAddressReply(frame, udpPayloadOffset, payloadLength, reply)
            } else {
                expectedReply.contentEquals(reply)
            }
            if (!approvedReply) {
                if (dns) relayMismatchedDnsReplyDropped = true
                return
            }

            synchronized(relayLock) {
                expireRelayIfNeeded()
                if (!relayEnabled || tunnel !== descriptor || !outbound.isCurrent(flow, socket) ||
                    !isAuthorized()
                ) {
                    relayStage = "reply authorization ended"
                    outbound.retireWhere { it == flow }
                    return
                }
                val written = NetGuardUdpPacket.writeReply(flow.tuple, reply, RELAY_MTU, isAuthorized) {
                    AndroidNetGuardTun.writeFrame(descriptor.fileDescriptor, it, RELAY_MTU)
                }
                relayStage = if (written) "reply reinjected" else "reply rejected before tunnel write"
            }
        } finally {
            reply.fill(0)
        }
    }

    private fun isCurrentRelayUpstream(network: Network, routes: Set<RouteInfo>): Boolean {
        val connectivity = getSystemService(ConnectivityManager::class.java)
        return relayIpv4Upstreams[network] == routes &&
            AndroidUpstreamRoute.isUsableNetwork(connectivity.getNetworkCapabilities(network)) &&
            AndroidUpstreamRoute.matchingRoutes(connectivity.getLinkProperties(network), relayIpv4HostAddress) == routes
    }

    private fun isOwnAppForeground(): Boolean {
        val state = ActivityManager.RunningAppProcessInfo()
        ActivityManager.getMyMemoryState(state)
        return state.importance == ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND
    }

    private fun authorizeFixtureDns(port: Int) = synchronized(relayLock) {
        val probePolicy = policy ?: return@synchronized
        val identity = relayApp ?: return@synchronized
        if (!fixturePolicyReady || !relayEnabled || relayUsesLease || tunnel == null) return@synchronized
        val connectivity = getSystemService(ConnectivityManager::class.java)
        dnsLeaseGranted = probePolicy.authorizeTemporarily(identity, relayIpv4Resolver, LEASE_MILLIS,
            ownerAuthenticated = true, deviceUnlocked = isDeviceAvailable(), appForeground = isOwnAppForeground(),
            vpnReady = AndroidVpnPosture.read(connectivity) == AndroidVpnPosture.VPN,
            localEndpoint = NetGuardLocalEndpoint(RELAY_SOURCE, port))
    }

    private fun startFixtureLease(primaryPort: Int, peerPort: Int) = synchronized(relayLock) {
        val probePolicy = policy ?: return@synchronized
        val identity = relayApp ?: return@synchronized
        if (!fixturePolicyReady || relayEnabled || tunnel == null || primaryPort == peerPort) return@synchronized
        val connectivity = getSystemService(ConnectivityManager::class.java)
        val vpnReady = AndroidVpnPosture.read(connectivity) == AndroidVpnPosture.VPN
        // The debug test supplies the authentication decision. The production owner gate is separate.
        relayUsesLease = listOf(primaryPort, peerPort).all { port ->
            probePolicy.authorizeTemporarily(
                identity, relayDestination, LEASE_MILLIS,
                ownerAuthenticated = true,
                deviceUnlocked = isDeviceAvailable(),
                appForeground = isOwnAppForeground(),
                vpnReady = vpnReady,
                localEndpoint = NetGuardLocalEndpoint(RELAY_SOURCE, port),
            )
        }
        if (!relayUsesLease) probePolicy.revokeAllTemporaryAuthorizations()
        relaySent = false
        relayStage = "lease requested"
        relayExpired = false
        relayUpstreamLeaseRevoked = false
        relayIdleFlowRetired = false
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
        relayLeaseStarted = false
        relayExpired = true
    }

    private fun hasFlowLease(flow: NetGuardFlowKey): Boolean =
        policy?.hasTemporaryFlowAuthorization(flow) == true

    private fun revokeFixtureFlow(port: Int) = synchronized(relayLock) {
        val app = relayApp ?: return@synchronized
        val local = NetGuardLocalEndpoint(RELAY_SOURCE, port)
        if (!relayUsesLease || policy?.revokeTemporaryFlow(app, relayDestination, local) != true) return@synchronized
        relayFlowRevoked = outbound.retireWhere { !hasFlowLease(it) } > 0
        expireRelayIfNeeded()
    }

    private fun closeRelay(corruptSignature: Boolean) {
        synchronized(relayLock) {
            fixturePolicyReady = false
            closeRelaySocket()
            policy?.revokeAllTemporaryAuthorizations()
            val accepted = installFixtureRules(decisionOnlyRules, corruptSignature)
            fixturePolicyReady = accepted
            relayRevoked = accepted
            relayPolicyUpdateRejected = !accepted
        }
    }

    /** Signs only the synthetic rules generated in this emulator fixture. */
    private fun installFixtureRules(rules: List<NetGuardRule>, corruptSignature: Boolean = false): Boolean {
        val store = fixturePolicyStore ?: return false
        val keys = fixtureSigningKey ?: return false
        val revision = fixturePolicyRevision + 1
        val payload = NetGuardPolicy.signedPayload(revision, rules)
        val signature = runCatching {
            Signature.getInstance(DeviceIdentity.ALGORITHM).run {
                initSign(keys.private)
                update(payload)
                sign()
            }
        }.getOrNull() ?: return false
        if (corruptSignature) signature[0] = 0
        if (!store.install(payload, signature)) return false
        fixturePolicyRevision = revision
        return true
    }

    private fun closeRelaySocket() {
        relayEnabled = false
        relayUsesLease = false
        relayLeaseStarted = false
        outbound.retireWhere { true }
    }

    private fun stopProbe() {
        val callback = synchronized(relayLock) { upstreamCallback.also { upstreamCallback = null } }
        callback?.let {
            getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(it)
        }
        val descriptor = tunnel
        tunnel = null
        synchronized(relayLock) {
            fixturePolicyReady = false
            relayIpv4Upstreams.clear()
            restoredPolicyRevision = 0L
            policy?.revokeAllTemporaryAuthorizations()
            closeRelaySocket()
            policy = null
            fixtureSigningKey = null
            fixturePolicyStore = null
            fixturePolicyDirectory?.deleteRecursively()
            fixturePolicyDirectory = null
        }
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
        unregisterReceiver(screenOffReceiver)
        stopProbe()
        super.onDestroy()
    }

    companion object {
        const val STOP = "com.bobsome1.watchdawg.sensor.STOP_NETGUARD_PROBE"
        const val REVOKE_RELAY = "com.bobsome1.watchdawg.sensor.REVOKE_NETGUARD_RELAY"
        const val START_DNS_LEASE = "com.bobsome1.watchdawg.sensor.START_NETGUARD_DNS_LEASE"
        const val REVOKE_WITH_BAD_SIGNATURE = "com.bobsome1.watchdawg.sensor.REVOKE_NETGUARD_BAD_SIGNATURE"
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
        private val relayIpv4HostAddress = checkNotNull(NetGuardIpLiteral.parse(RELAY_HOST, 4))
        private val relayIpv4Resolver = NetGuardDestination(4, RELAY_HOST, 17, DNS_PORT)
        private val relayIpv6HostAddress = checkNotNull(NetGuardIpLiteral.parse(RELAY_IPV6, 6)).hostAddress
        private val relayIpv6Peer = NetGuardDestination(6, "::1", 17, RELAY_PORT)
        private const val CHANNEL = "netguard-authorization-test"
        const val LEASE_MILLIS = 5500L
        private const val MAX_RELAY_FLOWS = 3
        private const val RELAY_MTU = 1500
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
        private val DNS_QUERY = byteArrayOf(0x4e, 0x47, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7) +
            "fixture".encodeToByteArray() + byteArrayOf(7) + "invalid".encodeToByteArray() + byteArrayOf(0, 0, 28, 0, 1)
        private val IPV6_DNS_PROBES = listOf(DNS_QUERY, DNS_QUERY.copyOf().apply { this[1] = 0x48 })
        private val IPV4_DNS_PROBES = listOf(0x44, 0x45, 0x46).map { id ->
            DNS_QUERY.copyOf().apply {
                this[1] = id.toByte()
                this[size - 3] = 1
            }
        }
        private val RELAY_PROBES = listOf(
            ALLOWED_PROBE, REVOKED_PROBE, LEASE_PROBE, PEER_PROBE, SURVIVOR_PROBE,
            "NETGUARD-FLOW-REVOKED".encodeToByteArray(),
            "NETGUARD-EXPIRED".encodeToByteArray(), "NETGUARD-EXPIRED-PEER".encodeToByteArray(),
            "NETGUARD-SCREEN-OFF".encodeToByteArray(), "NETGUARD-SCREEN-OFF-PEER".encodeToByteArray(),
            "NETGUARD-UPSTREAM-REVOKED".encodeToByteArray(), "NETGUARD-UPSTREAM-REVOKED-PEER".encodeToByteArray(),
            "NETGUARD-UPSTREAM-ARRIVAL-REVOKED".encodeToByteArray(),
            "NETGUARD-POLICY-REJECTED".encodeToByteArray(),
            "NETGUARD-POLICY-RECOVERED-NO-LEASE".encodeToByteArray(),
        )
        @JvmField @Volatile var lastDecision: String? = null
        @JvmField @Volatile var relayOversizedReplyDropped = false
        @JvmField @Volatile var relayMismatchedDnsReplyDropped = false
        @JvmField @Volatile var relaySent = false
        @JvmField @Volatile var restoredPolicyRevision = 0L
        @JvmField @Volatile var relayStage = "inactive"
        @JvmField @Volatile var relayOutboundPayloadBytes = 0L
        @JvmField @Volatile var relayRevoked = false
        @JvmField @Volatile var relayPolicyUpdateRejected = false
        @JvmField @Volatile var relayLeaseStarted = false
        @JvmField @Volatile var dnsLeaseGranted = false
        @JvmField @Volatile var relayExpired = false
        @JvmField @Volatile var relayUpstreamLeaseRevoked = false
        @JvmField @Volatile var relayUpstreamArrivals = 0
        @JvmField @Volatile var relayFlowRevoked = false
        @JvmField @Volatile var relayIdleFlowRetired = false
    }
}
