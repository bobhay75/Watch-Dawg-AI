package com.bobsome1.watchdawg.sensor

import android.os.SystemClock
import java.util.UUID

/** Process-local handoff from the authenticated dashboard to the private preview service. */
internal object NetGuardVpnStartRequest {
    const val NONCE = "netguard-start-nonce"
    private data class Pending(val nonce: String, val plan: NetGuardPolicyTrust.VpnPlan, val deadline: Long)
    private var pending: Pending? = null
    @Volatile var tunnelOpened = false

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
