package com.bobsome1.watchdawg.sensor

import com.bobsome1.watchdawg.netguard.TcpOpeningClaim
import java.net.InetSocketAddress

internal data class NetGuardPacketAssessment(
    val decision: NetGuardDecision,
    val tuple: NetGuardTransportTuple? = null,
    val flow: NetGuardFlowKey? = null,
    val udpPayloadOffset: Int? = null,
    val tcpOpeningSequence: Int? = null,
) {
    val opensTcpConnection: Boolean get() = tcpOpeningSequence != null
}

/** An active VPN may pass its reusable read buffer here without retaining packet data. */
internal class NetGuardPacketGate(
    private val identity: NetGuardIdentitySource,
    private val policy: NetGuardPolicy,
    private val isVpnReady: () -> Boolean,
    private val isDeviceUnlocked: () -> Boolean,
    private val isForeground: (NetGuardAppIdentity) -> Boolean,
) {
    private val tcpClaim = TcpOpeningClaim()
    private var tcpOpeningFlow: NetGuardFlowKey? = null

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
        val flow = if (decision.allowed && app != null && tuple != null) {
            NetGuardFlowKey(app, tuple, decision.ruleGeneration, decision.leaseGeneration)
        } else null
        if (flow != null && flow.tuple.remote.requiresDnsPolicy()) {
            val payloadOffset = metadata?.udpPayloadOffset
            if (payloadOffset == null || !policy.permitsDnsQuery(flow, packet, payloadOffset, frameLength - payloadOffset)) {
                return NetGuardPacketAssessment(NetGuardDecision(false, NetGuardDecisionReason.DNS_QUERY_DENIED), tuple)
            }
        }
        if (flow != null && !policy.isCurrentFlow(flow)) {
            return NetGuardPacketAssessment(NetGuardDecision(false, NetGuardDecisionReason.POLICY_CHANGED), tuple)
        }
        if (flow != null && flow.leaseGeneration > 0 && !policy.hasTemporaryFlowAuthorization(flow)) {
            return NetGuardPacketAssessment(NetGuardDecision(false, NetGuardDecisionReason.DEFAULT_DENY), tuple)
        }
        val openingSequence = metadata?.tcpOpeningSequence
        if (flow != null && openingSequence != null && flow.leaseGeneration > 0) {
            rememberTcpOpening(flow, openingSequence)
        }
        return NetGuardPacketAssessment(
            decision, tuple, flow, if (flow != null) metadata?.udpPayloadOffset else null,
            if (flow != null) metadata?.tcpOpeningSequence else null,
        )
    }

    fun mayKeepFlows(): Boolean {
        if (isReady() && isUnlocked()) return true
        policy.revokeAllTemporaryAuthorizations()
        return false
    }

    /** Revalidates an idle leased socket without retaining or replaying a packet. */
    fun mayKeepTemporaryFlow(flow: NetGuardFlowKey): Boolean {
        if (!mayKeepFlows() || !policy.isCurrentFlow(flow)) return false
        val app = flow.app
        val eligible = runCatching {
            !identity.hasAmbiguousUid(app.uid) && identity.identityForUid(app.uid) == app &&
                isForeground(app)
        }.getOrDefault(false)
        if (!eligible) {
            policy.revokeAppTemporaryAuthorizations(app)
            return false
        }
        if (!NetGuardFlowAttribution.stillOwns(flow, identity)) {
            policy.revokeTemporaryFlow(app, flow.tuple.remote, flow.tuple.local, flow.leaseGeneration)
            return false
        }
        return mayKeepFlows() && policy.hasTemporaryFlowAuthorization(flow)
    }

    @Synchronized
    private fun rememberTcpOpening(flow: NetGuardFlowKey, sequence: Int) {
        if (tcpOpeningFlow != null) return
        val socket = NetGuardFlowAttribution.socketTuple(flow.tuple.local, flow.tuple.remote) ?: return
        if (policy.permitsTcpConnect(flow, socket.remote) &&
            tcpClaim.acceptsPacket(socket.local, socket.remote, true, sequence)
        ) tcpOpeningFlow = flow
    }

    /** Gives an authenticated CONNECT one opportunity to take the original signed flow. */
    @Synchronized
    fun claimTcpRelay(peer: InetSocketAddress): NetGuardFlowKey? {
        val flow = tcpOpeningFlow ?: return null
        if (!mayRelayTcp(flow, peer) || tcpClaim.claim(peer) == null) return null
        return flow
    }

    /** Rechecks a lease and Android socket ownership before relaying to the authenticated numeric peer. */
    fun mayRelayTcp(flow: NetGuardFlowKey, peer: InetSocketAddress): Boolean =
        policy.permitsTcpConnect(flow, peer) && mayKeepTemporaryFlow(flow) &&
            policy.permitsTcpConnect(flow, peer)

    /** Rechecks an admitted standing flow while its upstream socket is waiting for traffic. */
    fun mayKeepStandingFlow(flow: NetGuardFlowKey): Boolean {
        if (!mayKeepFlows() || !policy.isCurrentFlow(flow)) return false
        val app = flow.app
        val installed = runCatching {
            !identity.hasAmbiguousUid(app.uid) && identity.identityForUid(app.uid) == app
        }.getOrDefault(false)
        if (!installed || !NetGuardFlowAttribution.stillOwns(flow, identity)) return false
        val foreground = runCatching { isForeground(app) }.getOrDefault(false)
        return mayKeepFlows() && policy.hasStandingFlowAuthorization(flow, foreground)
    }

    private fun isReady() = runCatching(isVpnReady).getOrDefault(false)

    private fun isUnlocked() = runCatching(isDeviceUnlocked).getOrDefault(false)
}
