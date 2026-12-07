package com.bobsome1.watchdawg.sensor

import java.io.OutputStream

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
    private var lastClock = 0L

    @Synchronized
    fun credentialConfirmed() {
        revokeAll()
        val now = readClock() ?: return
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

    fun writeExport(
        lease: Lease,
        bytes: ByteArray,
        isDeadboltActive: () -> Boolean,
        openDestination: () -> OutputStream?,
    ) {
        try {
            check(!isDeadboltActive() && canExport(lease))
            checkNotNull(openDestination()).use { output ->
                // The Android provider can block here while the device locks or the lease expires.
                check(!isDeadboltActive() && consumeExport(lease))
                output.write(bytes)
            }
        } finally {
            cancelExport(lease)
            bytes.fill(0)
        }
    }

    @Synchronized
    private fun canExport(lease: Lease): Boolean = export === lease && valid(lease)

    @Synchronized
    fun consumeExport(lease: Lease): Boolean {
        if (export !== lease) return false
        export = null
        return valid(lease)
    }

    @Synchronized
    fun cancelExport(lease: Lease) {
        if (export === lease) export = null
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
        val now = readClock() ?: return false
        if (now >= lease.expiresAt) {
            revokeAll()
            return false
        }
        return true
    }

    private fun readClock(): Long? {
        val now = elapsedRealtime()
        if (now < lastClock) {
            revokeAll()
            return null
        }
        lastClock = now
        return now
    }

    companion object {
        const val SESSION_MILLIS = 60_000L
    }
}
