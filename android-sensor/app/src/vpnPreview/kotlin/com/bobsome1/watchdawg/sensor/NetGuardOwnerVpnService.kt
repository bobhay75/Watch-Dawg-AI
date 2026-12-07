package com.bobsome1.watchdawg.sensor

import android.app.ActivityManager
import android.app.KeyguardManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.SystemClock
import android.util.Log
import com.bobsome1.watchdawg.sensor.NetGuardVpnStartRequest.Status
import com.bobsome1.watchdawg.netguard.AndroidUpstreamRoute
import com.bobsome1.watchdawg.netguard.NetGuardUpstreamRoute
import java.io.IOException
import java.net.DatagramSocket
import java.net.Socket
import java.net.InetSocketAddress
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException

/** Single-app, destination-scoped UDP preview. Only the authenticated dashboard can request startup. */
internal interface NetGuardTcpPreviewTransport : AutoCloseable {
    fun offer(assessment: NetGuardPacketAssessment, frame: ByteArray, length: Int)
    fun drain(writeFrame: (ByteArray) -> Unit)
}

internal open class NetGuardOwnerVpnService : VpnService() {
    private val lock = Any()
    @Volatile private var tunnel: ParcelFileDescriptor? = null
    private data class UpstreamExchange(
        val socket: NetGuardUdpTransport.ProtectedSocket,
        val route: NetGuardUpstreamRoute,
    )

    private val activeSockets = mutableMapOf<NetGuardFlowKey, UpstreamExchange>()
    private val pendingFlows = mutableSetOf<NetGuardFlowKey>()
    private var tcpProbeLease: NetGuardVpnStartRequest.ProbeLease? = null
    private var tcpTransport: NetGuardTcpPreviewTransport? = null

    protected open val supportsTcpTest = false

    protected open fun openTcpTransport(upstream: Network, gate: NetGuardPacketGate,
        destination: NetGuardDestination, deadline: Long): NetGuardTcpPreviewTransport? = null

    private val udpWorkers = Executors.newFixedThreadPool(MAX_PARALLEL_EXCHANGES) { task ->
        Thread(task, "NetGuard-UDP")
    }
    private var upstreamObserver: ConnectivityManager.NetworkCallback? = null
    @Volatile private var upstreamBlocked = false
    @Volatile private var upstreamLost = false
    private val connectivity by lazy { getSystemService(ConnectivityManager::class.java) }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == NetGuardVpnStartRequest.STOP) {
            // Android binds the active VPN. Release its descriptor before stopping the started service.
            closeTunnel()
            report(Status.CLOSED)
            stopSelf(startId)
            return START_NOT_STICKY
        }
        val start = NetGuardVpnStartRequest.takeStart(intent?.getStringExtra(NetGuardVpnStartRequest.NONCE))
        if (tunnel != null) return START_NOT_STICKY
        if (start == null || (start.tcpTest && !supportsTcpTest) || !ownerAvailable()) {
            if (start != null) report(Status.START_FAILED)
            stopSelf(startId)
            return START_NOT_STICKY
        }
        val requested = start.plan
        report(Status.STARTING)
        var failure = Status.START_FAILED
        try {
            val notifications = getSystemService(NotificationManager::class.java)
            notifications.createNotificationChannel(
                NotificationChannel(CHANNEL, "NetGuard VPN preview", NotificationManager.IMPORTANCE_LOW)
            )
            startForeground(NOTIFICATION_ID, notification())
            check(AndroidVpnPosture.read(connectivity) == AndroidVpnPosture.NON_VPN && prepare(this) == null)
            val upstream = checkNotNull(connectivity.activeNetwork)
            check(AndroidUpstreamRoute.isUsableNetwork(connectivity.getNetworkCapabilities(upstream)))
            val identity = AndroidNetGuardIdentitySource(connectivity, packageManager)
            failure = Status.POLICY_REJECTED
            check(requested.scope.packages == setOf(packageName))
            val generation = NetGuardPolicyTrust.policyChangeGeneration
            val policy = checkNotNull(
                NetGuardPolicyTrust(this).loadReviewedVpnStore(requested, identity)?.verifiedPolicy()
            )
            val tcpDestination = if (start.tcpTest) {
                val rule = checkNotNull(policy.previewTcpProbeRule())
                check(rule.app.packageName == packageName && rule.destination == requested.tcpProbeDestination)
                rule.destination
            } else {
                check(requested.previewUdpRoutes.isNotEmpty())
                null
            }
            failure = Status.START_FAILED
            val builder = Builder().setSession("NetGuard VPN preview").setMtu(MTU)
                .addAddress("198.18.0.1", 32).addAddress("fd00::1", 128)
                .setUnderlyingNetworks(arrayOf(upstream)).addAllowedApplication(packageName)
            if (tcpDestination == null) {
                requested.previewUdpRoutes.forEach { builder.addRoute(it.address, it.prefixLength) }
            } else {
                builder.addRoute(tcpDestination.address, if (tcpDestination.ipVersion == 6) 128 else 32)
            }
            check(ownerAvailable() && SystemClock.elapsedRealtime() < start.deadline &&
                generation == NetGuardPolicyTrust.policyChangeGeneration)
            val descriptor = checkNotNull(builder.establish())
            NetGuardVpnStartRequest.resetTraffic()
            tunnel = descriptor
            observeUpstream(descriptor, upstream, policy)
            val vpnReady = {
                tunnel === descriptor && generation == NetGuardPolicyTrust.policyChangeGeneration &&
                    AndroidVpnPosture.read(connectivity) == AndroidVpnPosture.VPN
            }
            NetGuardVpnStartRequest.probeTarget = policy.previewProbeRule(packageName)?.takeIf { tcpDestination == null }?.let { rule ->
                val authorizer: ((DatagramSocket, Long, () -> Boolean) -> NetGuardVpnStartRequest.ProbeLease?)? =
                    if (rule.requireUdpLease) { socket, ownerDeadline, ownerStillAuthorized ->
                        authorizeProbeSocket(socket, rule, policy, identity, vpnReady, ownerDeadline, ownerStillAuthorized)
                    } else null
                NetGuardVpnStartRequest.ProbeTarget(rule.destination, authorizer)
            }
            NetGuardVpnStartRequest.tcpProbeTarget = policy.previewTcpProbeRule()
                ?.takeIf { it.destination == tcpDestination }
                ?.let { createTcpProbeTarget(it, policy, identity, vpnReady) }
            report(if (tcpDestination == null) Status.OPEN else Status.TCP_OPEN)
            val gate = NetGuardPacketGate(identity, policy,
                isVpnReady = vpnReady, isDeviceUnlocked = ::ownerAvailable, isForeground = { appIsForeground() })
            Thread({ runTunnel(descriptor, upstream, gate, policy, generation, tcpDestination) }, "NetGuard-preview").start()
        } catch (error: Exception) {
            closeTunnel()
            report(failure)
            Log.w(CHANNEL, "Preview startup ended: ${failure.name} (${error.javaClass.simpleName})")
            stopSelf(startId)
        }
        return START_NOT_STICKY
    }

    private fun notification(): Notification {
        val openDashboard = PendingIntent.getActivity(this, 0,
            Intent(this, DeepSentinelActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val notification = Notification.Builder(this, CHANNEL)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle("Limited NetGuard VPN preview")
            .setContentText("Watch-Dawg destinations only")
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setOngoing(true)
            .setContentIntent(openDashboard)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            val stop = PendingIntent.getService(this, 1,
                Intent(this, javaClass).setAction(NetGuardVpnStartRequest.STOP),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
            notification.addAction(Notification.Action.Builder(
                null, "Stop VPN preview", stop
            ).setAuthenticationRequired(true).build())
        }
        return notification.build()
    }

    private fun ownerAvailable(): Boolean =
        getSystemService(PowerManager::class.java).isInteractive &&
            !getSystemService(KeyguardManager::class.java).isDeviceLocked &&
            !DeepSentinelActivity.deadboltActive(this)

    private fun appIsForeground(): Boolean {
        val state = ActivityManager.RunningAppProcessInfo()
        ActivityManager.getMyMemoryState(state)
        return state.importance == ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND
    }

    private fun authorizeProbeSocket(
        socket: DatagramSocket,
        rule: NetGuardRule,
        policy: NetGuardPolicy,
        identity: AndroidNetGuardIdentitySource,
        vpnReady: () -> Boolean,
        ownerDeadline: Long,
        ownerStillAuthorized: () -> Boolean,
    ): NetGuardVpnStartRequest.ProbeLease? = synchronized(lock) {
        val local = socket.localSocketAddress as? InetSocketAddress ?: return null
        val remote = socket.remoteSocketAddress as? InetSocketAddress ?: return null
        val destination = rule.destination
        val expectedAddress = NetGuardIpLiteral.parse(destination.address, destination.ipVersion) ?: return null
        val localAddress = local.address.hostAddress ?: return null
        val endpoint = NetGuardLocalEndpoint(localAddress, local.port)
        if (remote.address != expectedAddress || remote.port != destination.port) return null
        val uid = identity.ownerUid(NetGuardSocketTuple(destination.protocolNumber, local, remote))
        if (uid != rule.app.uid || identity.hasAmbiguousUid(uid) || identity.identityForUid(uid) != rule.app) return null
        if (!policy.authorizeTemporarily(rule.app, destination, PROBE_LEASE_MILLIS,
                ownerAuthenticated = ownerStillAuthorized(), deviceUnlocked = ownerAvailable(),
                appForeground = appIsForeground(), vpnReady = vpnReady(), localEndpoint = endpoint,
                ownerDeadline = ownerDeadline)
        ) return null
        val grant = policy.exactTemporaryFlowAuthorization(rule.app, destination, endpoint) ?: return null
        NetGuardVpnStartRequest.ProbeLease(grant.expiresAt) {
            synchronized(lock) {
                policy.revokeTemporaryFlow(rule.app, destination, endpoint, grant.generation)
                activeSockets.entries.firstOrNull { (flow, _) ->
                    flow.leaseGeneration == grant.generation && flow.app == rule.app &&
                        flow.tuple.local == endpoint && flow.tuple.remote == destination
                }?.value?.socket?.close()
                socket.close()
            }
        }
    }

    private fun createTcpProbeTarget(
        rule: NetGuardRule,
        policy: NetGuardPolicy,
        identity: AndroidNetGuardIdentitySource,
        vpnReady: () -> Boolean,
    ): NetGuardVpnStartRequest.TcpProbeTarget {
        val destination = rule.destination
        val tunAddress = if (destination.ipVersion == 6) "fd00::1" else "198.18.0.1"
        val expectedLocal = checkNotNull(NetGuardIpLiteral.parse(tunAddress, destination.ipVersion))
        return NetGuardVpnStartRequest.TcpProbeTarget(destination, tunAddress) { socket, deadline, authenticated ->
            synchronized(lock) {
                val local = socket.localSocketAddress as? InetSocketAddress
                if (tcpProbeLease != null || socket.isClosed || socket.isConnected ||
                    local?.address != expectedLocal || identity.hasAmbiguousUid(rule.app.uid) ||
                    identity.identityForUid(rule.app.uid) != rule.app
                ) return@synchronized null
                val endpoint = NetGuardLocalEndpoint(checkNotNull(local.address.hostAddress), local.port)
                if (!policy.authorizeTemporarily(rule.app, destination, PROBE_LEASE_MILLIS,
                        ownerAuthenticated = authenticated(), deviceUnlocked = ownerAvailable(),
                        appForeground = appIsForeground(), vpnReady = vpnReady(), localEndpoint = endpoint,
                        ownerDeadline = deadline)
                ) return@synchronized null
                // Android attributes the first SYN before the packet gate can open an upstream relay.
                val grant = policy.exactTemporaryFlowAuthorization(rule.app, destination, endpoint)
                    ?: return@synchronized null
                NetGuardVpnStartRequest.ProbeLease(grant.expiresAt) {
                    synchronized(lock) {
                        policy.revokeTemporaryFlow(rule.app, destination, endpoint, grant.generation)
                        runCatching { tcpTransport?.close() }
                        runCatching { socket.close() }
                    }
                }.also { tcpProbeLease = it }
            }
        }
    }

    private fun runTunnel(descriptor: ParcelFileDescriptor, upstream: Network, gate: NetGuardPacketGate,
        policy: NetGuardPolicy, generation: Long, tcpDestination: NetGuardDestination?) {
        var lastFlowCheck = SystemClock.elapsedRealtime()
        try {
            AndroidNetGuardTun.readFrames(descriptor.fileDescriptor, MTU, { tunnel === descriptor }, {
                val mayKeepFlows = gate.mayKeepFlows()
                synchronized(lock) {
                    if (tunnel === descriptor) {
                        tcpTransport?.drain {
                            AndroidNetGuardTun.writeFrame(descriptor.fileDescriptor, it, MTU)
                        }
                        val now = SystemClock.elapsedRealtime()
                        tcpProbeLease?.let { if (!mayKeepFlows || now >= it.expiresAtMillis) it.close() }
                        if (!mayKeepFlows) {
                            closeActiveSockets()
                        } else if (now - lastFlowCheck >= FLOW_CHECK_INTERVAL_MILLIS) {
                            lastFlowCheck = now
                            for ((flow, exchange) in activeSockets) {
                                val permitted = if (flow.leaseGeneration > 0) {
                                    gate.mayKeepTemporaryFlow(flow)
                                } else {
                                    gate.mayKeepStandingFlow(flow)
                                }
                                if (!permitted) exchange.socket.close()
                            }
                        }
                        report(when {
                            generation != NetGuardPolicyTrust.policyChangeGeneration -> Status.POLICY_CHANGED
                            !ownerAvailable() -> Status.PAUSED
                            !mayKeepFlows || !upstreamAvailable(upstream) ->
                                Status.UPSTREAM_UNAVAILABLE
                            else -> if (tcpDestination == null) Status.OPEN else Status.TCP_OPEN
                        })
                    }
                }
            }) { frame, length ->
                val assessment = gate.inspect(frame, length)
                val flow = assessment.flow
                val payloadOffset = assessment.udpPayloadOffset
                if (tcpDestination == null && flow != null && payloadOffset != null) {
                    queueExchange(descriptor, upstream, gate, frame, length, flow, payloadOffset)
                } else if (flow != null && flow.tuple.remote == tcpDestination) {
                    synchronized(lock) {
                        if (tunnel !== descriptor) return@synchronized
                        if (tcpTransport == null && assessment.opensTcpConnection) {
                            val authorization = policy.exactTemporaryFlowAuthorization(flow.app,
                                flow.tuple.remote, flow.tuple.local)
                            if (authorization != null && authorization.generation == flow.leaseGeneration) {
                                tcpTransport = openTcpTransport(upstream, gate, flow.tuple.remote, authorization.expiresAt)
                            }
                        }
                        tcpTransport?.offer(assessment, frame, length)
                    }
                } else if (!assessment.decision.allowed) {
                    synchronized(lock) {
                        if (tunnel === descriptor) NetGuardVpnStartRequest.recordPolicyDenial()
                    }
                }
            }
        } catch (_: Exception) {
            // The foreground service exits on loss of its descriptor or unexpected transport failure.
        } finally {
            failTunnel(descriptor)
        }
    }

    private fun failTunnel(descriptor: ParcelFileDescriptor) = synchronized(lock) {
        if (tunnel === descriptor) {
            closeTunnel()
            report(Status.TUNNEL_FAILED)
            stopSelf()
        }
    }

    private fun observeUpstream(
        descriptor: ParcelFileDescriptor, upstream: Network, policy: NetGuardPolicy,
    ) = synchronized(lock) {
        upstreamBlocked = false
        upstreamLost = false
        fun retireUpstream() {
            policy.revokeAllTemporaryAuthorizations()
            closeActiveSockets()
        }
        val observer = object : ConnectivityManager.NetworkCallback() {
            override fun onLost(network: Network) {
                synchronized(lock) {
                    if (network != upstream || tunnel !== descriptor) return
                    upstreamLost = true
                    retireUpstream()
                }
            }

            override fun onBlockedStatusChanged(network: Network, blocked: Boolean) {
                synchronized(lock) {
                    if (network != upstream || tunnel !== descriptor) return
                    upstreamBlocked = blocked
                    if (blocked) retireUpstream()
                }
            }

            override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
                synchronized(lock) {
                    if (network != upstream || tunnel !== descriptor) return
                    if (!AndroidUpstreamRoute.isUsableNetwork(capabilities)) retireUpstream()
                }
            }

            override fun onLinkPropertiesChanged(network: Network, links: LinkProperties) {
                synchronized(lock) {
                    if (network != upstream || tunnel !== descriptor) return
                    for ((flow, active) in activeSockets) {
                        if (NetGuardUpstreamRoute.capture(links, active.route.peer) != active.route) {
                            if (flow.leaseGeneration > 0) {
                                policy.revokeTemporaryFlow(flow.app, flow.tuple.remote, flow.tuple.local,
                                    flow.leaseGeneration)
                            }
                            active.socket.close()
                        }
                    }
                }
            }
        }
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .build()
        connectivity.registerNetworkCallback(request, observer)
        upstreamObserver = observer
    }

    private fun upstreamAvailable(upstream: Network): Boolean = !upstreamLost && !upstreamBlocked &&
        AndroidUpstreamRoute.isUsableNetwork(connectivity.getNetworkCapabilities(upstream))

    private fun queueExchange(descriptor: ParcelFileDescriptor, upstream: Network, gate: NetGuardPacketGate,
        frame: ByteArray, length: Int, flow: NetGuardFlowKey, payloadOffset: Int) {
        synchronized(lock) {
            if (tunnel !== descriptor) return
            if (!upstreamAvailable(upstream)) {
                NetGuardVpnStartRequest.recordUpstreamDrop()
                return
            }
            if (pendingFlows.size >= MAX_PARALLEL_EXCHANGES || flow in pendingFlows) {
                NetGuardVpnStartRequest.recordBusyDrop()
                return
            }
            val destination = flow.tuple.remote
            val peer = NetGuardIpLiteral.parse(destination.address, destination.ipVersion) ?: return
            val route = NetGuardUpstreamRoute.capture(connectivity.getLinkProperties(upstream), peer)
            if (route == null) {
                NetGuardVpnStartRequest.recordUpstreamDrop()
                return
            }
            pendingFlows.add(flow)
            val workFrame = frame.copyOf(length)
            try {
                udpWorkers.execute {
                    try {
                        exchange(descriptor, upstream, gate, workFrame, length, flow, payloadOffset, route)
                    } catch (_: Exception) {
                        failTunnel(descriptor)
                    } finally {
                        workFrame.fill(0)
                        synchronized(lock) { pendingFlows.remove(flow) }
                    }
                }
            } catch (_: RejectedExecutionException) {
                workFrame.fill(0)
                pendingFlows.remove(flow)
                NetGuardVpnStartRequest.recordBusyDrop()
            }
        }
    }

    private fun exchange(descriptor: ParcelFileDescriptor, upstream: Network, gate: NetGuardPacketGate,
        frame: ByteArray, length: Int, flow: NetGuardFlowKey, payloadOffset: Int, route: NetGuardUpstreamRoute) {
        val remote = flow.tuple.remote
        fun routeAvailable(): Boolean = upstreamAvailable(upstream) &&
            NetGuardUpstreamRoute.capture(connectivity.getLinkProperties(upstream), route.peer) == route
        val authorized = {
            tunnel === descriptor && gate.inspect(frame, length).flow == flow && routeAvailable()
        }
        val current = synchronized(lock) {
            if (tunnel !== descriptor) return
            if (!routeAvailable()) {
                NetGuardVpnStartRequest.recordUpstreamDrop()
                return
            }
            try {
                NetGuardUdpTransport.open(remote, UPSTREAM_TIMEOUT_MILLIS, authorized, ::protect) {
                    upstream.bindSocket(it)
                    true
                }?.also { activeSockets[flow] = UpstreamExchange(it, route) }
            } catch (_: IOException) {
                null
            }
        } ?: return
        try {
            val sent = synchronized(lock) {
                val forwarded = NetGuardUdpTransport.sendPacket(current, flow, frame, length, authorized)
                if (forwarded) NetGuardVpnStartRequest.datagramForwarded(length - payloadOffset)
                forwarded
            }
            if (!sent) return
            val dns = remote.requiresDnsPolicy()
            val overhead = if (remote.ipVersion == 6) 48 else 28
            val maxReplyPayload = if (dns) 512 else MTU - overhead
            NetGuardUdpTransport.forwardReply(current, flow, maxReplyPayload, MTU, lock,
                approveReply = { reply ->
                    !dns || NetGuardDnsPolicy.matchesApprovedReply(frame, payloadOffset, length - payloadOffset, reply)
                },
                isAuthorized = authorized,
            ) {
                AndroidNetGuardTun.writeFrame(descriptor.fileDescriptor, it, MTU)
                NetGuardVpnStartRequest.datagramReturned()
            }
        } catch (_: IOException) {
            // Drop traffic when the protected upstream socket becomes unavailable.
        } finally {
            synchronized(lock) {
                current.close()
                if (activeSockets[flow]?.socket === current) activeSockets.remove(flow)
            }
        }
    }

    private fun report(status: Status) {
        NetGuardVpnStartRequest.status = status
    }

    /** The caller holds the flow lock. The workers wipe their frame copies on exit. */
    private fun closeActiveSockets() {
        activeSockets.values.forEach { it.socket.close() }
        activeSockets.clear()
    }

    private fun closeTunnel() = synchronized(lock) {
        val descriptor = tunnel
        tunnel = null
        upstreamObserver?.let { observer ->
            runCatching { connectivity.unregisterNetworkCallback(observer) }
        }
        upstreamObserver = null
        NetGuardVpnStartRequest.tcpProbeTarget = null
        tcpProbeLease?.close()
        tcpProbeLease = null
        runCatching { tcpTransport?.close() }
        tcpTransport = null
        closeActiveSockets()
        NetGuardVpnStartRequest.resetTraffic()
        NetGuardVpnStartRequest.probeTarget = null
        if (NetGuardVpnStartRequest.status.tunnelOpened) report(Status.CLOSED)
        runCatching { descriptor?.close() }
    }

    override fun onRevoke() {
        closeTunnel()
        stopSelf()
    }

    override fun onDestroy() {
        closeTunnel()
        udpWorkers.shutdown()
        stopForeground(STOP_FOREGROUND_REMOVE)
        super.onDestroy()
    }

    private companion object {
        const val CHANNEL = "netguard-owner-preview"
        const val NOTIFICATION_ID = 2
        const val MAX_PARALLEL_EXCHANGES = 2
        const val UPSTREAM_TIMEOUT_MILLIS = 350
        const val PROBE_LEASE_MILLIS = 3_000L
        const val FLOW_CHECK_INTERVAL_MILLIS = 250L
        const val MTU = 1500
    }
}
