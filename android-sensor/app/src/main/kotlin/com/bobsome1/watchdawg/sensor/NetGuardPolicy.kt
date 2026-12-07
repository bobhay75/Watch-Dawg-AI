package com.bobsome1.watchdawg.sensor

import java.net.InetSocketAddress
import java.security.PublicKey
import java.security.Signature
import org.json.JSONObject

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

internal data class NetGuardLocalEndpoint(val address: String, val port: Int)

internal data class NetGuardTunnelRoute(val address: String, val prefixLength: Int)

internal data class NetGuardTunnelScope(
    val packages: Set<String>,
    val routes: Set<NetGuardTunnelRoute>,
)

internal data class NetGuardRule @JvmOverloads constructor(
    val app: NetGuardAppIdentity,
    val destination: NetGuardDestination,
    val allowInBackground: Boolean = false,
    val dnsNames: Set<String> = emptySet(),
    val requireDnsLease: Boolean = false,
    val requireUdpLease: Boolean = false,
    val requireTcpLease: Boolean = false,
)

internal enum class NetGuardDecisionReason {
    ALLOWED_BY_RULE,
    ALLOWED_BY_TEMPORARY_LEASE,
    VPN_NOT_READY,
    OWNER_LOCKED,
    CLOCK_UNVERIFIED,
    MALFORMED_PACKET,
    UNATTRIBUTED_APPLICATION,
    BACKGROUND_NOT_ALLOWED,
    DNS_QUERY_DENIED,
    POLICY_CHANGED,
    DEFAULT_DENY,
}

internal data class NetGuardDecision(
    val allowed: Boolean,
    val reason: NetGuardDecisionReason,
    val ruleGeneration: Long = 0,
    val leaseGeneration: Long = 0,
)

/**
 * Deterministic, default-deny policy core. The caller must supply package identity and packet
 * metadata obtained from trusted Android APIs. This class itself does not observe or enforce
 * network traffic, persist policies, or prove that a VPN route is active.
 */
internal class NetGuardPolicy(
    private val elapsedRealtime: () -> Long,
    private val maximumLeaseMillis: Long = DEFAULT_MAXIMUM_LEASE_MILLIS,
    private val trustedPolicyKey: PublicKey? = null,
    private val minimumSignedRevision: Long = 1L,
) {
    private data class TemporaryLease(
        val app: NetGuardAppIdentity,
        val destination: NetGuardDestination,
        val localEndpoint: NetGuardLocalEndpoint?,
        val expiresAt: Long,
        val generation: Long,
    )

    private var rules = emptyMap<Pair<NetGuardAppIdentity, NetGuardDestination>, NetGuardRule>()
    private val leases = mutableListOf<TemporaryLease>()
    private var lastLeaseClock = 0L
    private var signedRevision = 0L
    private var ruleGeneration = 0L
    private var leaseGeneration = 0L

    @Synchronized
    fun acceptedSignedRevision(): Long = signedRevision

    /** Scopes a tunnel to verified installed applications and numeric destinations from standing rules. */
    @Synchronized
    fun tunnelScope(identity: NetGuardIdentitySource): NetGuardTunnelScope? {
        if (signedRevision == 0L || rules.isEmpty() || identity.sdkInt < 29) return null
        val apps = rules.values.map { it.app }.toSet()
        val verified = runCatching {
            apps.all { !identity.hasAmbiguousUid(it.uid) && identity.identityForUid(it.uid) == it }
        }.getOrDefault(false)
        if (!verified) return null
        return NetGuardTunnelScope(apps.map { it.packageName }.toSet(), rules.values.map {
            val destination = it.destination
            NetGuardTunnelRoute(destination.address, if (destination.ipVersion == 4) 32 else 128)
        }.toSet())
    }

    @Synchronized
    fun previewUdpRoutes(): Set<NetGuardTunnelRoute> = rules.values.asSequence()
        .filter { rule ->
            rule.destination.protocolNumber == UDP &&
                (!rule.destination.requiresDnsPolicy() || rule.dnsNames.isNotEmpty())
        }
        .map { rule ->
            val destination = rule.destination
            NetGuardTunnelRoute(destination.address, if (destination.ipVersion == 4) 32 else 128)
        }
        .toSet()

    /** A preview can offer a probe when one exact signed non-DNS UDP peer is unambiguous. */
    @Synchronized
    fun previewProbeRule(packageName: String): NetGuardRule? {
        if (signedRevision == 0L) return null
        return rules.values.singleOrNull { rule ->
            rule.app.packageName == packageName && rule.destination.protocolNumber == UDP &&
                !rule.destination.requiresDnsPolicy()
        }
    }

    /** Test-only TCP consent can name one signed destination requiring an exact temporary lease. */
    @Synchronized
    fun previewTcpProbeRule(): NetGuardRule? {
        if (signedRevision == 0L) return null
        return rules.values.singleOrNull {
            it.requireTcpLease && it.destination.protocolNumber == TCP && it.destination.port != DNS_PORT
        }
    }

    init {
        require(maximumLeaseMillis in 1..MAXIMUM_ALLOWED_LEASE_MILLIS)
        require(minimumSignedRevision > 0 && (trustedPolicyKey != null || minimumSignedRevision == 1L))
    }

    @Synchronized
    fun replaceRules(newRules: Collection<NetGuardRule>) {
        check(trustedPolicyKey == null) { "This policy requires signed rules" }
        installRules(newRules.mapNotNull(::normalizeRule))
    }

    /** The verification key is supplied by trusted configuration. Revisions are tracked in memory. */
    @Synchronized
    fun installSignedRules(revision: Long, newRules: List<NetGuardRule>, signature: ByteArray): Boolean {
        val key = trustedPolicyKey ?: return false
        if (newRules.size > 512 || signature.size !in 1..MAX_SIGNATURE_BYTES) return false
        val supplied = newRules.map { it.copy(dnsNames = it.dnsNames.toSet()) }
        val normalized = prepareSignedRules(revision, supplied) ?: return false
        val payload = signedPayload(revision, supplied)
        if (payload.size > MAX_SIGNED_PAYLOAD_BYTES || !verifies(key, payload, signature)) return false
        installRules(normalized)
        signedRevision = revision
        return true
    }

    /** Loads the exact canonical bytes accepted by the signer, such as from a stored snapshot. */
    @JvmOverloads
    @Synchronized
    fun installEncodedSignedRules(payload: ByteArray, signature: ByteArray,
        persist: (ByteArray, ByteArray) -> Boolean = { _, _ -> true }): Boolean {
        if (payload.size !in 1..MAX_SIGNED_PAYLOAD_BYTES || signature.size !in 1..MAX_SIGNATURE_BYTES) return false
        val stablePayload = payload.copyOf()
        val stableSignature = signature.copyOf()
        val (revision, normalized) = verifyEncodedRules(stablePayload, stableSignature) ?: return false
        if (!persist(stablePayload, stableSignature)) return false
        installRules(normalized)
        signedRevision = revision
        return true
    }

    @Synchronized
    fun reviewEncodedRevision(payload: ByteArray, signature: ByteArray): Long? {
        if (payload.size !in 1..MAX_SIGNED_PAYLOAD_BYTES || signature.size !in 1..MAX_SIGNATURE_BYTES) return null
        return verifyEncodedRules(payload.copyOf(), signature.copyOf())?.first
    }

    private fun verifyEncodedRules(stablePayload: ByteArray, stableSignature: ByteArray): Pair<Long, List<NetGuardRule>>? {
        val key = trustedPolicyKey ?: return null
        if (!verifies(key, stablePayload, stableSignature)) return null
        val decoded = try {
            val json = JSONObject(stablePayload.toString(Charsets.UTF_8))
            val revision = json.getLong("revision")
            val entries = json.getJSONArray("rules")
            if (entries.length() > 512) return null
            val rules = List(entries.length()) { index ->
                val rule = entries.getJSONObject(index)
                val names = rule.optJSONArray("dns_names")
                if (names != null && names.length() !in 1..MAX_DNS_NAMES) return null
                NetGuardRule(
                    NetGuardAppIdentity(rule.getInt("uid"), rule.getString("package"), rule.getString("signer_sha256")),
                    NetGuardDestination(rule.getInt("ip_version"), rule.getString("address"),
                        rule.getInt("protocol"), rule.getInt("port")),
                    rule.getBoolean("allow_in_background"),
                    if (names == null) emptySet() else (0 until names.length()).map { names.getString(it) }.toSet(),
                    rule.optBoolean("require_dns_lease", false),
                    rule.optBoolean("require_udp_lease", false),
                    rule.optBoolean("require_tcp_lease", false),
                )
            }
            revision to rules
        } catch (_: Exception) {
            return null
        }
        val (revision, decodedRules) = decoded
        val normalized = prepareSignedRules(revision, decodedRules) ?: return null
        if (!stablePayload.contentEquals(signedPayload(revision, decodedRules))) return null
        return revision to normalized
    }

    private fun prepareSignedRules(revision: Long, supplied: List<NetGuardRule>): List<NetGuardRule>? {
        if (revision < minimumSignedRevision || revision <= signedRevision || supplied.size > 512 || supplied.any {
            !SIGNED_PACKAGE.matches(it.app.packageName) || it.destination.address.length > 45
        }) return null
        return supplied.map { normalizeRule(it) ?: return null }
    }

    private fun verifies(key: PublicKey, payload: ByteArray, signature: ByteArray): Boolean = runCatching {
        Signature.getInstance(DeviceIdentity.ALGORITHM).run {
            initVerify(key)
            update(payload)
            verify(signature)
        }
    }.getOrDefault(false)

    private fun normalizeRule(rule: NetGuardRule): NetGuardRule? {
        val destination = rule.destination.normalizedOrNull() ?: return null
        val names = rule.dnsNames
        if (names.size > MAX_DNS_NAMES || names.isNotEmpty() && !destination.requiresDnsPolicy() ||
            names.any { name -> name.length > 253 || !DNS_NAME.matches(name) } ||
            rule.requireDnsLease && (names.isEmpty() || rule.allowInBackground) ||
            rule.requireUdpLease && (destination.protocolNumber != UDP ||
                destination.requiresDnsPolicy() || rule.allowInBackground) ||
            rule.requireTcpLease && (destination.protocolNumber != TCP || rule.allowInBackground)
        ) return null
        return rule.takeIf { it.app.isWellFormed() }?.copy(destination = destination, dnsNames = names.toSet())
    }

    private fun installRules(normalized: List<NetGuardRule>) {
        // Conflicting entries must require foreground regardless of their input order.
        val replacement = normalized.groupBy { it.app to it.destination }.mapValues { (_, matching) ->
            val first = matching.first()
            first.copy(allowInBackground = matching.all { it.allowInBackground },
                dnsNames = matching.drop(1).fold(first.dnsNames) { names, rule -> names intersect rule.dnsNames },
                requireDnsLease = matching.any { it.requireDnsLease },
                requireUdpLease = matching.any { it.requireUdpLease },
                requireTcpLease = matching.any { it.requireTcpLease })
        }
        ruleGeneration = Math.incrementExact(ruleGeneration)
        rules = replacement
        // A trust-policy change invalidates any temporary exception bound to the old rules.
        leases.clear()
    }

    @Synchronized
    fun isCurrentFlow(flow: NetGuardFlowKey): Boolean = flow.ruleGeneration == ruleGeneration

    @Synchronized
    fun permitsDnsQuery(flow: NetGuardFlowKey, packet: ByteArray, offset: Int, length: Int): Boolean {
        val destination = flow.tuple.remote.normalizedOrNull() ?: return false
        val rule = rules[flow.app to destination] ?: return false
        if (rule.requireDnsLease && !hasTemporaryFlowAuthorization(flow)) return false
        return NetGuardDnsPolicy.permitsQuery(packet, offset, length, rule.dnsNames)
    }

    /** Issues one exact application/destination lease after a trusted owner-authentication gate. */
    @JvmOverloads
    @Synchronized
    fun authorizeTemporarily(
        app: NetGuardAppIdentity,
        destination: NetGuardDestination,
        durationMillis: Long,
        ownerAuthenticated: Boolean,
        deviceUnlocked: Boolean,
        appForeground: Boolean,
        vpnReady: Boolean,
        localEndpoint: NetGuardLocalEndpoint? = null,
        ownerDeadline: Long = Long.MAX_VALUE,
    ): Boolean {
        val now = purgeExpired() ?: return false
        if (trustedPolicyKey != null && signedRevision == 0L) return false
        if (!ownerAuthenticated || !deviceUnlocked || !appForeground || !vpnReady ||
            !app.isWellFormed() ||
            durationMillis !in 1..maximumLeaseMillis
        ) return false
        val normalizedDestination = destination.normalizedOrNull() ?: return false
        val local = localEndpoint?.let { it.normalizedOrNull(destination.ipVersion) ?: return false }
        val existingRule = rules[app to normalizedDestination]
        if (normalizedDestination.requiresDnsPolicy()) {
            if (existingRule?.requireDnsLease != true || existingRule.dnsNames.isEmpty() || local == null) return false
        } else if (trustedPolicyKey != null && normalizedDestination.protocolNumber == TCP) {
            if (existingRule?.requireTcpLease != true || local == null) return false
        } else if (existingRule != null && (!(existingRule.requireUdpLease || existingRule.requireTcpLease) || local == null)) {
            return false
        }
        if (now >= ownerDeadline || now > Long.MAX_VALUE - durationMillis) return false
        val expiresAt = minOf(now + durationMillis, ownerDeadline)
        if (leaseGeneration == Long.MAX_VALUE) return false
        val sameDestination = leases.filter { it.app == app && it.destination == normalizedDestination }
        // A broad lease would continue to authorize a flow after its narrower lease is removed.
        if (sameDestination.any { (it.localEndpoint == null) != (local == null) }) return false
        if (leases.size >= MAX_ACTIVE_TEMPORARY_AUTHORIZATIONS &&
            sameDestination.none { it.localEndpoint == local }
        ) return false
        leases.removeAll { it.app == app && it.destination == normalizedDestination && it.localEndpoint == local }
        leases += TemporaryLease(app, normalizedDestination, local, expiresAt, ++leaseGeneration)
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
        if (purgeExpired() == null) return deny(NetGuardDecisionReason.CLOCK_UNVERIFIED)
        if (!vpnReady) {
            leases.clear()
            return deny(NetGuardDecisionReason.VPN_NOT_READY)
        }
        if (!deviceUnlocked) {
            leases.clear()
            return deny(NetGuardDecisionReason.OWNER_LOCKED)
        }
        val backgroundLeases = if (!foreground && app != null) {
            leases.filter { it.app == app }.also { leases.removeAll(it.toSet()) }
        } else {
            emptyList()
        }
        if (metadata == null) return deny(NetGuardDecisionReason.MALFORMED_PACKET)
        val destination = metadata.toDestinationOrNull()?.normalizedOrNull()
            ?: return deny(NetGuardDecisionReason.MALFORMED_PACKET)
        if (app == null || !app.isWellFormed()) {
            return deny(NetGuardDecisionReason.UNATTRIBUTED_APPLICATION)
        }

        // Fragment reassembly/association is not implemented. Deny every fragment to avoid
        // evaluating only the first packet while later fragments bypass port-level rules.
        if (metadata.fragmented || metadata.nonInitialFragment) {
            return deny(NetGuardDecisionReason.MALFORMED_PACKET)
        }
        val local = metadata.sourcePort?.let { NetGuardLocalEndpoint(metadata.sourceAddress, it) }
            ?.normalizedOrNull(metadata.ipVersion) ?: return deny(NetGuardDecisionReason.MALFORMED_PACKET)
        val matchingLeases = if (foreground) leases else backgroundLeases
        val lease = matchingLeases.firstOrNull {
                it.app == app && it.destination == destination && (it.localEndpoint == null || it.localEndpoint == local)
        }
        if (lease != null) {
            return if (foreground) {
                NetGuardDecision(true, NetGuardDecisionReason.ALLOWED_BY_TEMPORARY_LEASE, ruleGeneration, lease.generation)
            } else {
                deny(NetGuardDecisionReason.BACKGROUND_NOT_ALLOWED)
            }
        }
        return decideStandingRule(app, destination, foreground)
    }

    @Synchronized
    fun hasStandingFlowAuthorization(flow: NetGuardFlowKey, foreground: Boolean): Boolean {
        if (purgeExpired() == null || flow.leaseGeneration != 0L || !isCurrentFlow(flow)) return false
        val destination = flow.tuple.remote.normalizedOrNull() ?: return false
        return decideStandingRule(flow.app, destination, foreground).allowed
    }

    private fun decideStandingRule(app: NetGuardAppIdentity, destination: NetGuardDestination,
        foreground: Boolean): NetGuardDecision {
        val rule = rules[app to destination]
            ?: return deny(NetGuardDecisionReason.DEFAULT_DENY)
        if (rule.requireDnsLease || rule.requireUdpLease || rule.requireTcpLease) return deny(NetGuardDecisionReason.DEFAULT_DENY)
        if (!foreground && !rule.allowInBackground) {
            return deny(NetGuardDecisionReason.BACKGROUND_NOT_ALLOWED)
        }
        return NetGuardDecision(true, NetGuardDecisionReason.ALLOWED_BY_RULE, ruleGeneration)
    }

    @Synchronized
    fun revokeAllTemporaryAuthorizations() {
        leases.clear()
    }

    @Synchronized
    fun revokeAppTemporaryAuthorizations(app: NetGuardAppIdentity) {
        leases.removeAll { it.app == app }
    }

    @Synchronized
    fun activeTemporaryAuthorizationCount(): Int {
        purgeExpired()
        return leases.size
    }

    @Synchronized
    fun revokeTemporaryFlow(app: NetGuardAppIdentity, destination: NetGuardDestination,
        localEndpoint: NetGuardLocalEndpoint, expectedGeneration: Long? = null): Boolean {
        purgeExpired()
        val normalizedDestination = destination.normalizedOrNull() ?: return false
        val local = localEndpoint.normalizedOrNull(destination.ipVersion) ?: return false
        // A destination-wide lease also authorizes this flow. Revoke the entire grant
        // because it cannot exclude one local endpoint.
        return leases.removeAll {
            it.app == app && it.destination == normalizedDestination &&
                (it.localEndpoint == null || it.localEndpoint == local) &&
                (expectedGeneration == null || it.generation == expectedGeneration)
        }
    }

    data class ExactFlowAuthorization(val expiresAt: Long, val generation: Long)

    @Synchronized
    fun exactTemporaryFlowAuthorization(app: NetGuardAppIdentity, destination: NetGuardDestination,
        endpoint: NetGuardLocalEndpoint): ExactFlowAuthorization? {
        purgeExpired() ?: return null
        val remote = destination.normalizedOrNull() ?: return null
        val local = endpoint.normalizedOrNull(remote.ipVersion) ?: return null
        return leases.firstOrNull { it.app == app && it.destination == remote && it.localEndpoint == local }
            ?.let { ExactFlowAuthorization(it.expiresAt, it.generation) }
    }

    /** The flow must come from an attributed TCP packet, and the peer from the authenticated CONNECT. */
    @Synchronized
    fun permitsTcpConnect(flow: NetGuardFlowKey, peer: InetSocketAddress): Boolean {
        if (trustedPolicyKey == null || !isCurrentFlow(flow) || flow.leaseGeneration <= 0L) return false
        val remote = flow.tuple.remote.normalizedOrNull() ?: return false
        if (remote.protocolNumber != TCP || rules[flow.app to remote]?.requireTcpLease != true) return false
        val address = NetGuardIpLiteral.parse(remote.address, remote.ipVersion) ?: return false
        if (peer != InetSocketAddress(address, remote.port)) return false
        return exactTemporaryFlowAuthorization(flow.app, remote, flow.tuple.local)?.generation == flow.leaseGeneration
    }

    @Synchronized
    fun hasTemporaryFlowAuthorization(flow: NetGuardFlowKey): Boolean =
        flow.ruleGeneration == ruleGeneration && flow.leaseGeneration > 0 &&
            hasTemporaryFlowAuthorization(flow.app, flow.tuple.remote, flow.tuple.local, flow.leaseGeneration)

    @Synchronized
    fun hasTemporaryFlowAuthorization(app: NetGuardAppIdentity, destination: NetGuardDestination,
        localEndpoint: NetGuardLocalEndpoint, expectedGeneration: Long? = null): Boolean {
        purgeExpired()
        val normalizedDestination = destination.normalizedOrNull() ?: return false
        val local = localEndpoint.normalizedOrNull(destination.ipVersion) ?: return false
        return leases.any {
            it.app == app && it.destination == normalizedDestination &&
                (it.localEndpoint == null || it.localEndpoint == local) &&
                (expectedGeneration == null || it.generation == expectedGeneration)
        }
    }

    private fun purgeExpired(): Long? {
        val now = elapsedRealtime()
        // A regressed clock must never lengthen a grant or make a revoked grant reappear.
        if (now < lastLeaseClock) {
            leases.clear()
            return null
        }
        lastLeaseClock = now
        leases.removeAll { now >= it.expiresAt }
        return now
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

    private fun NetGuardLocalEndpoint.normalizedOrNull(ipVersion: Int): NetGuardLocalEndpoint? {
        if (port !in 1..65535) return null
        val normalized = NetGuardIpLiteral.parse(address, ipVersion)?.hostAddress ?: return null
        return copy(address = normalized)
    }

    companion object {
        const val DEFAULT_MAXIMUM_LEASE_MILLIS = 5 * 60_000L
        const val MAXIMUM_ALLOWED_LEASE_MILLIS = 15 * 60_000L
        const val MAX_ACTIVE_TEMPORARY_AUTHORIZATIONS = 128
        private const val TCP = 6
        private const val UDP = 17
        private const val DNS_PORT = 53
        private const val MAX_DNS_NAMES = 16
        private val DNS_NAME = Regex("[a-z0-9-]{1,63}(\\.[a-z0-9-]{1,63})*")
        const val MAX_SIGNED_PAYLOAD_BYTES = 320 * 1024
        const val MAX_SIGNATURE_BYTES = 144
        private val SIGNED_PACKAGE = Regex("[A-Za-z0-9_.]{1,255}")

        fun signedPayload(revision: Long, rules: List<NetGuardRule>): ByteArray = CanonicalJson.encode(mapOf(
            "format" to "watch-dawg.netguard.rules.v1",
            "revision" to revision,
            "rules" to rules.map { rule ->
                buildMap<String, Any> {
                    putAll(mapOf(
                        "uid" to rule.app.uid,
                        "package" to rule.app.packageName,
                        "signer_sha256" to rule.app.signerSha256,
                        "ip_version" to rule.destination.ipVersion,
                        "address" to rule.destination.address,
                        "protocol" to rule.destination.protocolNumber,
                        "port" to rule.destination.port,
                        "allow_in_background" to rule.allowInBackground,
                    ))
                    if (rule.dnsNames.isNotEmpty()) put("dns_names", rule.dnsNames.sorted())
                    if (rule.requireDnsLease) put("require_dns_lease", true)
                    if (rule.requireUdpLease) put("require_udp_lease", true)
                    if (rule.requireTcpLease) put("require_tcp_lease", true)
                }
            },
        )).toByteArray(Charsets.UTF_8)
    }
}

internal fun NetGuardDestination.requiresDnsPolicy(): Boolean = protocolNumber == 17 && port == 53
