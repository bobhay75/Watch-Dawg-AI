package com.bobsome1.watchdawg.sensor

import android.os.SystemClock
import java.util.UUID

/** Process-local handoff from the authenticated dashboard to the private preview service. */
internal object NetGuardVpnStartRequest {
    const val NONCE = "netguard-start-nonce"
    const val STOP = "com.bobsome1.watchdawg.sensor.STOP_OWNER_VPN_PREVIEW"
    private data class Pending(val nonce: String, val plan: NetGuardPolicyTrust.VpnPlan, val deadline: Long)
    private var pending: Pending? = null
    enum class Status(val label: String, val tunnelOpened: Boolean = false) {
        CLOSED("Disabled · VPN preview tunnel is closed"),
        STARTING("Unverified · Android is starting the VPN preview"),
        OPEN("Tunnel opened · limited UDP preview", true),
        PAUSED("Disabled · VPN preview is paused while the device is locked or Deadbolt is active", true),
        UPSTREAM_UNAVAILABLE("Unverified · The preview’s pinned upstream is unavailable", true),
        POLICY_CHANGED("Disabled · The policy changed. Stop and review the preview again.", true),
        START_FAILED("Error · Android could not start the VPN preview"),
        POLICY_REJECTED("Error · The reviewed VPN policy changed or could not be verified"),
        TUNNEL_FAILED("Error · The VPN preview tunnel closed unexpectedly"),
    }

    @Volatile var status = Status.CLOSED

    @Synchronized
    fun offer(plan: NetGuardPolicyTrust.VpnPlan, deadline: Long): String =
        UUID.randomUUID().toString().also { pending = Pending(it, plan, deadline) }

    @Synchronized
    fun take(nonce: String?): NetGuardPolicyTrust.VpnPlan? {
        val request = pending ?: return null
        val now = SystemClock.elapsedRealtime()
        if (now < 0L || now >= request.deadline) {
            pending = null
            return null
        }
        if (request.nonce != nonce) return null
        pending = null
        return request.plan
    }
}
