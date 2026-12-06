package com.bobsome1.watchdawg.sensor

internal data class NetGuardPacketAssessment(
    val decision: NetGuardDecision,
    val tuple: NetGuardTransportTuple? = null,
    val flow: NetGuardFlowKey? = null,
)

/** An active VPN may pass its reusable read buffer here without retaining packet data. */
internal class NetGuardPacketGate(
    private val identity: NetGuardIdentitySource,
    private val policy: NetGuardPolicy,
    private val isVpnReady: () -> Boolean,
    private val isDeviceUnlocked: () -> Boolean,
    private val isForeground: (NetGuardAppIdentity) -> Boolean,
) {
    fun inspect(packet: ByteArray, frameLength: Int): NetGuardPacketAssessment {
        if (!isReady()) return NetGuardPacketAssessment(policy.decide(null, null, false, false, false))
        if (!isUnlocked()) return NetGuardPacketAssessment(policy.decide(null, null, false, false, true))

        val metadata = IpPacketParser.parse(packet, frameLength, strict = true)
        val tuple = metadata?.let {
            NetGuardTransportTuple(
                NetGuardLocalEndpoint(it.sourceAddress, checkNotNull(it.sourcePort)),
                NetGuardDestination(it.ipVersion, it.destinationAddress, it.protocolNumber, checkNotNull(it.destinationPort)),
            )
        }
        val attribution = metadata?.let { NetGuardFlowAttribution.resolve(it, identity) }
        val app = attribution?.app
        val foreground = app?.let { runCatching { isForeground(it) }.getOrDefault(false) } ?: false
        // Android lookups can outlast a lock or a VPN state transition.
        val decision = policy.decide(metadata, app, foreground, isUnlocked(), isReady())
        val flow = if (decision.allowed && app != null && tuple != null) NetGuardFlowKey(app, tuple) else null
        return NetGuardPacketAssessment(decision, tuple, flow)
    }

    fun mayKeepFlows(): Boolean {
        if (isReady() && isUnlocked()) return true
        policy.revokeAllTemporaryAuthorizations()
        return false
    }

    private fun isReady() = runCatching(isVpnReady).getOrDefault(false)

    private fun isUnlocked() = runCatching(isDeviceUnlocked).getOrDefault(false)
}
