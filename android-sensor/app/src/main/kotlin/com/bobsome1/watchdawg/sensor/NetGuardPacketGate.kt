package com.bobsome1.watchdawg.sensor

/** An active VPN may pass its reusable read buffer here without retaining packet data. */
internal class NetGuardPacketGate(
    private val identity: NetGuardIdentitySource,
    private val policy: NetGuardPolicy,
    private val isVpnReady: () -> Boolean,
    private val isDeviceUnlocked: () -> Boolean,
    private val isForeground: (NetGuardAppIdentity) -> Boolean,
) {
    fun inspect(packet: ByteArray, frameLength: Int): NetGuardDecision {
        if (!isReady()) return policy.decide(null, null, false, false, false)
        if (!isUnlocked()) return policy.decide(null, null, false, false, true)

        val metadata = IpPacketParser.parse(packet, frameLength, strict = true)
        val attribution = metadata?.let { NetGuardFlowAttribution.resolve(it, identity) }
        val app = attribution?.app
        val foreground = app?.let { runCatching { isForeground(it) }.getOrDefault(false) } ?: false
        // Android lookups can outlast a lock or a VPN state transition.
        return policy.decide(metadata, app, foreground, isUnlocked(), isReady())
    }

    private fun isReady() = runCatching(isVpnReady).getOrDefault(false)

    private fun isUnlocked() = runCatching(isDeviceUnlocked).getOrDefault(false)
}
