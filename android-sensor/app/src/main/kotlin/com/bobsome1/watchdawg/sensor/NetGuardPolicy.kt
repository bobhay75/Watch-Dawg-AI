package com.bobsome1.watchdawg.sensor

/** Identity fields must come from PackageManager, never from an app's packet or UI claim. */
internal data class NetGuardAppIdentity(
    val uid: Int,
    val packageName: String,
    val signerSha256: String,
) {
    fun isWellFormed(): Boolean = uid >= 0 && packageName.isNotBlank() &&
        signerSha256.matches(Regex("[0-9a-fA-F]{64}"))
}

internal data class NetGuardDestination(
    val ipVersion: Int,
    val address: String,
    val protocolNumber: Int,
    val port: Int,
)

internal data class NetGuardRule(
    val app: NetGuardAppIdentity,
    val destination: NetGuardDestination,
    val allowInBackground: Boolean = false,
)

internal enum class NetGuardDecisionReason {
    ALLOWED_BY_RULE,
    ALLOWED_BY_TEMPORARY_LEASE,
    VPN_NOT_READY,
    OWNER_LOCKED,
    MALFORMED_PACKET,
    UNATTRIBUTED_APPLICATION,
    BACKGROUND_NOT_ALLOWED,
    DEFAULT_DENY,
}

internal data class NetGuardDecision(
    val allowed: Boolean,
    val reason: NetGuardDecisionReason,
)

/**
 * Deterministic, default-deny policy core. The caller must supply package identity and packet
 * metadata obtained from trusted Android APIs. This class itself does not observe or enforce
 * network traffic, persist signed rules, or prove that a VPN route is active.
 */
internal class NetGuardPolicy(
    private val elapsedRealtime: () -> Long,
    private val maximumLeaseMillis: Long = DEFAULT_MAXIMUM_LEASE_MILLIS,
) {
    private data class TemporaryLease(
        val app: NetGuardAppIdentity,
        val destination: NetGuardDestination,
        val expiresAt: Long,
    )

    private val rules = mutableSetOf<NetGuardRule>()
    private val leases = mutableListOf<TemporaryLease>()

    init {
        require(maximumLeaseMillis in 1..MAXIMUM_ALLOWED_LEASE_MILLIS)
    }

    @Synchronized
    fun replaceRules(newRules: Collection<NetGuardRule>) {
        rules.clear()
        rules.addAll(newRules.mapNotNull { rule ->
            val destination = rule.destination.normalizedOrNull()
            if (rule.app.isWellFormed() && destination != null) rule.copy(destination = destination) else null
        })
        // A trust-policy change invalidates any temporary exception bound to the old rules.
        leases.clear()
    }

    /** Issues one exact application/destination lease after a trusted owner-authentication gate. */
    @Synchronized
    fun authorizeTemporarily(
        app: NetGuardAppIdentity,
        destination: NetGuardDestination,
        durationMillis: Long,
        ownerAuthenticated: Boolean,
        deviceUnlocked: Boolean,
        appForeground: Boolean,
        vpnReady: Boolean,
    ): Boolean {
        purgeExpired()
        if (!ownerAuthenticated || !deviceUnlocked || !appForeground || !vpnReady ||
            !app.isWellFormed() ||
            durationMillis !in 1..maximumLeaseMillis
        ) return false
        val normalizedDestination = destination.normalizedOrNull() ?: return false
        val now = elapsedRealtime()
        if (now < 0 || now > Long.MAX_VALUE - durationMillis) return false
        leases.removeAll { it.app == app && it.destination == normalizedDestination }
        leases += TemporaryLease(app, normalizedDestination, now + durationMillis)
        return true
    }

    @Synchronized
    fun decide(
        metadata: IpPacketParser.Metadata?,
        app: NetGuardAppIdentity?,
        foreground: Boolean,
        deviceUnlocked: Boolean,
        vpnReady: Boolean,
    ): NetGuardDecision {
        purgeExpired()
        if (!vpnReady) {
            leases.clear()
            return deny(NetGuardDecisionReason.VPN_NOT_READY)
        }
        if (!deviceUnlocked) {
            leases.clear()
            return deny(NetGuardDecisionReason.OWNER_LOCKED)
        }
        if (metadata == null) return deny(NetGuardDecisionReason.MALFORMED_PACKET)
        val destination = metadata.toDestinationOrNull()?.normalizedOrNull()
            ?: return deny(NetGuardDecisionReason.MALFORMED_PACKET)
        if (app == null || !app.isWellFormed()) {
            return deny(NetGuardDecisionReason.UNATTRIBUTED_APPLICATION)
        }

        // Fragment reassembly/association is not implemented. Deny every fragment to avoid
        // evaluating only the first packet while later fragments bypass port-level rules.
        if (metadata.fragmented) {
            return deny(NetGuardDecisionReason.MALFORMED_PACKET)
        }
        val lease = leases.firstOrNull { it.app == app && it.destination == destination }
        if (lease != null) {
            if (!foreground) {
                leases.remove(lease)
                return deny(NetGuardDecisionReason.BACKGROUND_NOT_ALLOWED)
            }
            return NetGuardDecision(true, NetGuardDecisionReason.ALLOWED_BY_TEMPORARY_LEASE)
        }
        val rule = rules.firstOrNull { it.app == app && it.destination == destination }
            ?: return deny(NetGuardDecisionReason.DEFAULT_DENY)
        if (!foreground && !rule.allowInBackground) {
            return deny(NetGuardDecisionReason.BACKGROUND_NOT_ALLOWED)
        }
        return NetGuardDecision(true, NetGuardDecisionReason.ALLOWED_BY_RULE)
    }

    @Synchronized
    fun revokeAllTemporaryAuthorizations() {
        leases.clear()
    }

    @Synchronized
    fun activeTemporaryAuthorizationCount(): Int {
        purgeExpired()
        return leases.size
    }

    private fun purgeExpired() {
        val now = elapsedRealtime()
        leases.removeAll { now < 0 || now >= it.expiresAt }
    }

    private fun deny(reason: NetGuardDecisionReason) = NetGuardDecision(false, reason)

    private fun IpPacketParser.Metadata.toDestinationOrNull(): NetGuardDestination? {
        val port = destinationPort ?: return null
        return NetGuardDestination(ipVersion, destinationAddress, protocolNumber, port)
    }

    private fun NetGuardDestination.normalizedOrNull(): NetGuardDestination? {
        if ((protocolNumber != TCP && protocolNumber != UDP) || port !in 1..65535) return null
        val normalizedAddress = NetGuardIpLiteral.parse(address, ipVersion)?.hostAddress ?: return null
        return copy(address = normalizedAddress)
    }

    companion object {
        const val DEFAULT_MAXIMUM_LEASE_MILLIS = 5 * 60_000L
        const val MAXIMUM_ALLOWED_LEASE_MILLIS = 15 * 60_000L
        private const val TCP = 6
        private const val UDP = 17
    }
}
