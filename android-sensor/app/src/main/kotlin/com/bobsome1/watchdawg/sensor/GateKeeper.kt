package com.bobsome1.watchdawg.sensor

/**
 * In-process authorization for the owner activity. Android credential confirmation is
 * handled by the activity. These leases never confer a system permission and are not saved.
 */
internal class GateKeeper(
    private val elapsedRealtime: () -> Long,
    private val isDeviceLocked: () -> Boolean,
) {
    internal class Lease internal constructor(
        val issuedAt: Long,
        val expiresAt: Long,
    )

    private var dashboard: Lease? = null
    private var export: Lease? = null

    @Synchronized
    fun credentialConfirmed() {
        revokeAll()
        val now = elapsedRealtime()
        if (!isDeviceLocked() && now in 0..(Long.MAX_VALUE - SESSION_MILLIS)) {
            dashboard = Lease(now, now + SESSION_MILLIS)
        }
    }

    @Synchronized
    fun dashboardLease(): Lease? {
        val lease = dashboard ?: return null
        return lease.takeIf { valid(it) }
    }

    @Synchronized
    fun authorizeExport(): Lease? {
        val session = dashboardLease() ?: return null
        return Lease(session.issuedAt, session.expiresAt).also { export = it }
    }

    @Synchronized
    fun consumeExport(lease: Lease): Boolean {
        if (export !== lease) return false
        export = null
        return valid(lease)
    }

    @Synchronized
    fun background(pickerPending: Boolean) {
        dashboard = null
        if (!pickerPending) export = null
    }

    @Synchronized
    fun revokeAll() {
        dashboard = null
        export = null
    }

    private fun valid(lease: Lease): Boolean {
        if (isDeviceLocked()) {
            revokeAll()
            return false
        }
        return elapsedRealtime() in lease.issuedAt until lease.expiresAt
    }

    companion object {
        const val SESSION_MILLIS = 60_000L
    }
}
