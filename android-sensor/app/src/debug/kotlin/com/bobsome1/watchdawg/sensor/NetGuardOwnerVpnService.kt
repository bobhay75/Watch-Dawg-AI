package com.bobsome1.watchdawg.sensor

import android.app.ActivityManager
import android.app.KeyguardManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.util.Log
import com.bobsome1.watchdawg.sensor.NetGuardVpnStartRequest.Status
import com.bobsome1.watchdawg.netguard.AndroidUpstreamRoute
import java.io.IOException

/** Single-app, destination-scoped UDP preview. Only the authenticated dashboard can request startup. */
class NetGuardOwnerVpnService : VpnService() {
    private val lock = Any()
    @Volatile private var tunnel: ParcelFileDescriptor? = null
    private var socket: NetGuardUdpTransport.ProtectedSocket? = null
    private val connectivity by lazy { getSystemService(ConnectivityManager::class.java) }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == NetGuardVpnStartRequest.STOP) {
            // Android binds the active VPN. Release its descriptor before stopping the started service.
            closeTunnel()
            report(Status.CLOSED)
            stopSelf(startId)
            return START_NOT_STICKY
        }
        val requested = NetGuardVpnStartRequest.take(intent?.getStringExtra(NetGuardVpnStartRequest.NONCE))
        if (tunnel != null) return START_NOT_STICKY
        if (requested == null || !ownerAvailable()) {
            if (requested != null) report(Status.START_FAILED)
            stopSelf(startId)
            return START_NOT_STICKY
        }
        report(Status.STARTING)
        var failure = Status.START_FAILED
        try {
            val notifications = getSystemService(NotificationManager::class.java)
            notifications.createNotificationChannel(
                NotificationChannel(CHANNEL, "NetGuard VPN preview", NotificationManager.IMPORTANCE_LOW)
            )
            startForeground(2, Notification.Builder(this, CHANNEL)
                .setSmallIcon(android.R.drawable.stat_sys_warning)
                .setContentTitle("Limited NetGuard VPN preview")
                .setContentText("Watch-Dawg destinations only. Stop in Watch-Dawg or Android VPN settings.")
                .build())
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
            failure = Status.START_FAILED
            val builder = Builder().setSession("NetGuard VPN preview").setMtu(MTU)
                .addAddress("198.18.0.1", 32).addAddress("fd00::1", 128)
                .setUnderlyingNetworks(arrayOf(upstream)).addAllowedApplication(packageName)
            requested.scope.routes.forEach { builder.addRoute(it.address, it.prefixLength) }
            check(ownerAvailable() && generation == NetGuardPolicyTrust.policyChangeGeneration)
            val descriptor = checkNotNull(builder.establish())
            NetGuardVpnStartRequest.resetTraffic()
            tunnel = descriptor
            report(Status.OPEN)
            val gate = NetGuardPacketGate(identity, policy,
                isVpnReady = {
                    tunnel === descriptor && generation == NetGuardPolicyTrust.policyChangeGeneration &&
                        AndroidVpnPosture.read(connectivity) == AndroidVpnPosture.VPN
                },
                isDeviceUnlocked = ::ownerAvailable,
                isForeground = {
                    val state = ActivityManager.RunningAppProcessInfo()
                    ActivityManager.getMyMemoryState(state)
                    state.importance == ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND
                },
            )
            Thread({ runTunnel(descriptor, upstream, gate, generation) }, "NetGuard-preview").start()
        } catch (error: Exception) {
            closeTunnel()
            report(failure)
            Log.w(CHANNEL, "Preview startup ended: ${failure.name} (${error.javaClass.simpleName})")
            stopSelf(startId)
        }
        return START_NOT_STICKY
    }

    private fun ownerAvailable(): Boolean =
        getSystemService(PowerManager::class.java).isInteractive &&
            !getSystemService(KeyguardManager::class.java).isDeviceLocked &&
            !DeepSentinelActivity.deadboltActive(this)

    private fun runTunnel(descriptor: ParcelFileDescriptor, upstream: Network, gate: NetGuardPacketGate,
        generation: Long) {
        try {
            AndroidNetGuardTun.readFrames(descriptor.fileDescriptor, MTU, { tunnel === descriptor }, {
                val mayKeepFlows = gate.mayKeepFlows()
                synchronized(lock) {
                    if (tunnel === descriptor) {
                        report(when {
                            generation != NetGuardPolicyTrust.policyChangeGeneration -> Status.POLICY_CHANGED
                            !ownerAvailable() -> Status.PAUSED
                            !mayKeepFlows ||
                                !AndroidUpstreamRoute.isUsableNetwork(connectivity.getNetworkCapabilities(upstream)) ->
                                Status.UPSTREAM_UNAVAILABLE
                            else -> Status.OPEN
                        })
                    }
                }
            }) { frame, length ->
                val assessment = gate.inspect(frame, length)
                val flow = assessment.flow
                val payloadOffset = assessment.udpPayloadOffset
                if (flow != null && payloadOffset != null) {
                    exchange(descriptor, upstream, gate, frame, length, flow, payloadOffset)
                } else if (!assessment.decision.allowed) {
                    synchronized(lock) {
                        if (tunnel === descriptor) NetGuardVpnStartRequest.recordPolicyDenial()
                    }
                }
            }
        } catch (_: Exception) {
            // The foreground service exits on loss of its descriptor or unexpected transport failure.
        } finally {
            synchronized(lock) {
                if (tunnel === descriptor) {
                    closeTunnel()
                    report(Status.TUNNEL_FAILED)
                    stopSelf()
                }
            }
        }
    }

    private fun exchange(descriptor: ParcelFileDescriptor, upstream: Network, gate: NetGuardPacketGate,
        frame: ByteArray, length: Int, flow: NetGuardFlowKey, payloadOffset: Int) {
        val remote = flow.tuple.remote
        val peer = NetGuardIpLiteral.parse(remote.address, remote.ipVersion) ?: return
        val routes = AndroidUpstreamRoute.matchingRoutes(connectivity.getLinkProperties(upstream), peer)
        val authorized = {
            routes.isNotEmpty() && tunnel === descriptor && gate.inspect(frame, length).flow == flow &&
                AndroidUpstreamRoute.isUsableNetwork(connectivity.getNetworkCapabilities(upstream)) &&
                AndroidUpstreamRoute.matchingRoutes(connectivity.getLinkProperties(upstream), peer) == routes
        }
        val current = synchronized(lock) {
            try {
                NetGuardUdpTransport.open(remote, 200, authorized, ::protect) {
                    upstream.bindSocket(it)
                    true
                }?.also { socket = it }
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
                if (socket === current) socket = null
            }
        }
    }

    private fun report(status: Status) {
        NetGuardVpnStartRequest.status = status
    }

    private fun closeTunnel() = synchronized(lock) {
        socket?.close()
        socket = null
        val descriptor = tunnel
        tunnel = null
        NetGuardVpnStartRequest.resetTraffic()
        if (NetGuardVpnStartRequest.status.tunnelOpened) report(Status.CLOSED)
        runCatching { descriptor?.close() }
    }

    override fun onRevoke() {
        closeTunnel()
        stopSelf()
    }

    override fun onDestroy() {
        closeTunnel()
        stopForeground(STOP_FOREGROUND_REMOVE)
        super.onDestroy()
    }

    private companion object {
        const val CHANNEL = "netguard-owner-preview"
        const val MTU = 1500
    }
}
