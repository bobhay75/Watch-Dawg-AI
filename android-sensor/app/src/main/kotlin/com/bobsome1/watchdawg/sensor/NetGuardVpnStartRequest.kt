package com.bobsome1.watchdawg.sensor

import android.os.SystemClock
import java.net.DatagramSocket
import java.net.Socket
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean

/** Process-local handoff from the authenticated dashboard to the private preview service. */
internal object NetGuardVpnStartRequest {
    const val NONCE = "netguard-start-nonce"
    const val STOP = "com.bobsome1.watchdawg.sensor.STOP_OWNER_VPN_PREVIEW"
    data class Start(val plan: NetGuardPolicyTrust.VpnPlan, val tcpTest: Boolean, val deadline: Long)
    private data class Pending(val nonce: String, val start: Start)
    private var pending: Pending? = null
    enum class Status(val label: String, val tunnelOpened: Boolean = false) {
        CLOSED("Disabled · VPN preview tunnel is closed"),
        STARTING("Unverified · Android is starting the VPN preview"),
        OPEN("Tunnel opened · limited UDP preview", true),
        TCP_OPEN("Tunnel opened · limited TCP test", true),
        PAUSED("Disabled · VPN preview is paused while the device is locked or Deadbolt is active", true),
        UPSTREAM_UNAVAILABLE("Unverified · The preview’s pinned upstream is unavailable", true),
        POLICY_CHANGED("Disabled · The policy changed. Stop and review the preview again.", true),
        START_FAILED("Error · Android could not start the VPN preview"),
        POLICY_REJECTED("Error · The reviewed VPN policy changed or could not be verified"),
        TUNNEL_FAILED("Error · The VPN preview tunnel closed unexpectedly"),
    }

    data class Traffic(
        val forwardedDatagrams: Long = 0,
        val forwardedPayloadBytes: Long = 0,
        val returnedDatagrams: Long = 0,
        val policyDeniedFrames: Long = 0,
        val busyDrops: Long = 0,
        val upstreamDrops: Long = 0,
        val uploadReviewThreshold: Long? = null,
        val sessionToken: Any = Any(),
    ) {
        val uploadReviewTriggered: Boolean
            get() = uploadReviewThreshold?.let { forwardedPayloadBytes >= it } ?: false
    }

    class ProbeLease(val expiresAtMillis: Long, private val revoke: () -> Unit) : AutoCloseable {
        private val closed = AtomicBoolean()
        val isClosed get() = closed.get()

        override fun close() {
            if (closed.compareAndSet(false, true)) revoke()
        }
    }

    class ProbeTarget(
        val destination: NetGuardDestination,
        val requestLease: ((DatagramSocket, Long, () -> Boolean) -> ProbeLease?)? = null,
    ) {
        // The target exists only when the policy has one non-DNS UDP peer for this app.
        val deniedPort = if (destination.port == 25183) 25184 else 25183
    }

    class TcpProbeTarget(
        val destination: NetGuardDestination,
        val localAddress: String,
        val requestLease: (Socket, Long, () -> Boolean) -> ProbeLease?,
    )

    @Volatile var tcpProbeTarget: TcpProbeTarget? = null
    @Volatile var probeTarget: ProbeTarget? = null
    @Volatile var status = Status.CLOSED
    @Volatile var traffic = Traffic()
        private set

    @Synchronized
    fun resetTraffic() {
        traffic = Traffic()
    }

    @Synchronized
    fun configureUploadReview(sessionToken: Any, thresholdBytes: Long?): Boolean {
        require(thresholdBytes == null || thresholdBytes > 0)
        if (!status.tunnelOpened || traffic.sessionToken !== sessionToken) return false
        traffic = traffic.copy(uploadReviewThreshold = thresholdBytes)
        return true
    }

    @Synchronized
    fun datagramForwarded(payloadBytes: Int) {
        traffic = traffic.copy(
            forwardedDatagrams = traffic.forwardedDatagrams + 1,
            forwardedPayloadBytes = traffic.forwardedPayloadBytes + payloadBytes,
        )
    }

    @Synchronized
    fun datagramReturned() {
        traffic = traffic.copy(returnedDatagrams = traffic.returnedDatagrams + 1)
    }

    @Synchronized
    fun recordPolicyDenial() {
        traffic = traffic.copy(policyDeniedFrames = traffic.policyDeniedFrames + 1)
    }

    @Synchronized
    fun recordUpstreamDrop() {
        traffic = traffic.copy(upstreamDrops = traffic.upstreamDrops + 1)
    }

    @Synchronized
    fun recordBusyDrop() {
        traffic = traffic.copy(busyDrops = traffic.busyDrops + 1)
    }

    @JvmOverloads
    @Synchronized
    fun offer(plan: NetGuardPolicyTrust.VpnPlan, deadline: Long, tcpTest: Boolean = false): String =
        UUID.randomUUID().toString().also { pending = Pending(it, Start(plan, tcpTest, deadline)) }

    fun take(nonce: String?): NetGuardPolicyTrust.VpnPlan? = takeStart(nonce)?.plan

    @Synchronized
    fun takeStart(nonce: String?): Start? {
        val request = pending ?: return null
        val now = SystemClock.elapsedRealtime()
        if (now < 0L || now >= request.start.deadline) {
            pending = null
            return null
        }
        if (request.nonce != nonce) return null
        pending = null
        return request.start
    }
}
