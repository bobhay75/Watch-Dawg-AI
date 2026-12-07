package com.bobsome1.watchdawg.sensor

import java.net.InetSocketAddress
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NetGuardPolicyTest {
    private var now = 10_000L
    private val policy = NetGuardPolicy({ now })

    @Test
    fun signedRulesRequireTrustedSignatureAndIncreasingRevision() {
        val keys = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
            .generateKeyPair()
        val signedPolicy = NetGuardPolicy({ now }, trustedPolicyKey = keys.public)
        var installed = app
        val identity = object : NetGuardIdentitySource {
            override val sdkInt = 35
            override fun ownerUid(tuple: NetGuardSocketTuple) = app.uid
            override fun identityForUid(uid: Int) = installed
            override fun hasAmbiguousUid(uid: Int) = false
        }
        val rule = NetGuardRule(app, destination)
        val rules = listOf(rule)
        fun sign(revision: Long, snapshot: List<NetGuardRule>): ByteArray =
            Signature.getInstance(DeviceIdentity.ALGORITHM).run {
                initSign(keys.private)
                update(NetGuardPolicy.signedPayload(revision, snapshot))
                sign()
            }

        assertFalse(signedPolicy.authorizeTemporarily(app, destination, 1000, true, true, true, true))
        assertTrue(runCatching { signedPolicy.replaceRules(rules) }.isFailure)
        assertFalse(signedPolicy.installSignedRules(1, rules, byteArrayOf(1)))
        assertFalse(signedPolicy.installSignedRules(1, listOf(rule.copy(allowInBackground = true)), sign(1, rules)))
        assertFalse(signedPolicy.decide(metadata(), app, true, true, true).allowed)
        assertNull(signedPolicy.tunnelScope(identity))
        assertTrue(signedPolicy.installSignedRules(1, rules, sign(1, rules)))
        assertTrue(signedPolicy.decide(metadata(), app, true, true, true).allowed)
        assertEquals(NetGuardTunnelScope(setOf(app.packageName), setOf(NetGuardTunnelRoute(destination.address, 32))),
            signedPolicy.tunnelScope(identity))
        installed = app.copy(signerSha256 = "b".repeat(64))
        assertNull(signedPolicy.tunnelScope(identity))
        installed = app

        val malformed = listOf(rule.copy(destination = destination.copy(port = 0)))
        assertFalse(signedPolicy.installSignedRules(2, malformed, sign(2, malformed)))
        assertTrue(signedPolicy.decide(metadata(), app, true, true, true).allowed)
        assertTrue(signedPolicy.installSignedRules(2, emptyList(), sign(2, emptyList())))
        assertNull(signedPolicy.tunnelScope(identity))
        assertFalse(signedPolicy.installSignedRules(1, rules, sign(1, rules)))
        assertFalse(signedPolicy.decide(metadata(), app, true, true, true).allowed)

        val restarted = NetGuardPolicy({ now }, trustedPolicyKey = keys.public, minimumSignedRevision = 2)
        assertFalse(restarted.installSignedRules(1, rules, sign(1, rules)))
        assertFalse(restarted.authorizeTemporarily(app, destination, 1000, true, true, true, true))
        assertTrue(restarted.installSignedRules(2, emptyList(), sign(2, emptyList())))
        assertFalse(restarted.installSignedRules(2, emptyList(), sign(2, emptyList())))

        val resolver = rule.copy(destination = destination.copy(protocolNumber = 17, port = 53),
            dnsNames = setOf("fixture.invalid"), requireDnsLease = true)
        val signedResolver = sign(3, listOf(resolver))
        assertFalse(restarted.installSignedRules(3, listOf(resolver.copy(requireDnsLease = false)), signedResolver))
        assertTrue(restarted.installSignedRules(3, listOf(resolver), signedResolver))
    }

    @Test
    fun signedTcpLeaseRequiresAnExactSocketAndWinsOverAStandingDuplicate() {
        val keys = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
            .generateKeyPair()
        val signedPolicy = NetGuardPolicy({ now }, trustedPolicyKey = keys.public)
        val rule = NetGuardRule(app, destination, requireTcpLease = true)
        val standing = rule.copy(requireTcpLease = false, allowInBackground = true)
        val payload = NetGuardPolicy.signedPayload(1, listOf(rule, standing))
        val signature = Signature.getInstance(DeviceIdentity.ALGORITHM).run {
            initSign(keys.private)
            update(payload)
            sign()
        }
        assertFalse(signedPolicy.installSignedRules(1, listOf(standing), signature))
        assertTrue(signedPolicy.installSignedRules(1, listOf(rule, standing), signature))
        assertEquals(destination, signedPolicy.previewTcpProbeRule()?.destination)
        assertTrue(signedPolicy.previewUdpRoutes().isEmpty())
        val packet = metadata()
        val local = NetGuardLocalEndpoint(packet.sourceAddress, checkNotNull(packet.sourcePort))
        assertFalse(signedPolicy.decide(packet, app, true, true, true).allowed)
        assertFalse(signedPolicy.authorizeTemporarily(app, destination, 1000, true, true, true, true))
        val unsignedPort = destination.copy(port = destination.port + 1)
        assertFalse(signedPolicy.authorizeTemporarily(app, unsignedPort, 1000, true, true, true, true, local))
        assertTrue(signedPolicy.authorizeTemporarily(app, destination, 1000, true, true, true, true, local))
        val decision = signedPolicy.decide(packet, app, true, true, true)
        assertEquals(NetGuardDecisionReason.ALLOWED_BY_TEMPORARY_LEASE, decision.reason)
        val flow = NetGuardFlowKey(app, NetGuardTransportTuple(local, destination),
            decision.ruleGeneration, decision.leaseGeneration)
        val peer = InetSocketAddress(checkNotNull(NetGuardIpLiteral.parse(destination.address, destination.ipVersion)),
            destination.port)
        assertTrue(signedPolicy.permitsTcpConnect(flow, peer))
        var unlocked = true
        var owner = app.uid
        val identity = object : NetGuardIdentitySource {
            override val sdkInt = 35
            override fun ownerUid(tuple: NetGuardSocketTuple) = owner
            override fun identityForUid(uid: Int) = app
            override fun hasAmbiguousUid(uid: Int) = false
        }
        val gate = NetGuardPacketGate(identity, signedPolicy, { true }, { unlocked }, { true })
        assertTrue(gate.mayRelayTcp(flow, peer))
        val syn = "450000280000000040060000c0000204c6336402c35001bb00000001000000005002200000000000"
            .chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        val staleGate = NetGuardPacketGate(identity, signedPolicy, { true }, { unlocked }, { true })
        assertNull(gate.claimTcpRelay(peer))
        assertEquals(flow, gate.inspect(syn, syn.size).flow)
        assertEquals(flow, staleGate.inspect(syn, syn.size).flow)
        assertNull(gate.claimTcpRelay(InetSocketAddress(peer.address, peer.port + 1)))
        assertEquals(flow, gate.claimTcpRelay(peer))
        assertNull(gate.claimTcpRelay(peer))
        assertFalse(signedPolicy.permitsTcpConnect(flow, InetSocketAddress(peer.address, peer.port + 1)))
        assertFalse(signedPolicy.permitsTcpConnect(flow, InetSocketAddress.createUnresolved(destination.address, peer.port)))
        val otherSocket = flow.copy(tuple = flow.tuple.copy(local = local.copy(port = local.port + 1)))
        assertFalse(signedPolicy.permitsTcpConnect(otherSocket, peer))
        assertFalse(signedPolicy.permitsTcpConnect(flow.copy(ruleGeneration = flow.ruleGeneration + 1), peer))
        assertFalse(signedPolicy.permitsTcpConnect(flow.copy(leaseGeneration = flow.leaseGeneration + 1), peer))
        assertFalse(signedPolicy.decide(packet.copy(sourcePort = local.port + 1), app, true, true, true).allowed)
        owner = app.uid + 1
        assertFalse(gate.mayRelayTcp(flow, peer))
        owner = app.uid
        assertFalse(gate.mayRelayTcp(flow, peer))
        assertTrue(signedPolicy.authorizeTemporarily(app, destination, 1000, true, true, true, true, local))
        val replacement = flow.copy(leaseGeneration = signedPolicy.decide(packet, app, true, true, true).leaseGeneration)
        assertTrue(gate.mayRelayTcp(replacement, peer))
        assertEquals(replacement, staleGate.inspect(syn, syn.size).flow)
        assertNull(staleGate.claimTcpRelay(peer))
        unlocked = false
        assertFalse(gate.mayRelayTcp(replacement, peer))
        unlocked = true
        assertFalse(gate.mayRelayTcp(replacement, peer))
        assertTrue(signedPolicy.authorizeTemporarily(app, destination, 1000, true, true, true, true, local))
        val expiring = flow.copy(leaseGeneration = signedPolicy.decide(packet, app, true, true, true).leaseGeneration)
        assertTrue(gate.mayRelayTcp(expiring, peer))
        now += 1000
        assertFalse(gate.mayRelayTcp(expiring, peer))
        assertFalse(signedPolicy.decide(packet, app, true, true, true).allowed)
    }

    @Test
    fun udpPreviewRoutesIncludeOnlyUsableUdpRules() {
        val tcp = NetGuardRule(app, destination, requireTcpLease = true)
        val dns = NetGuardRule(app, destination.copy(address = "192.0.2.9", protocolNumber = 17, port = 53))
        policy.replaceRules(listOf(tcp, dns))
        assertTrue(policy.previewUdpRoutes().isEmpty())
        policy.replaceRules(listOf(tcp, dns.copy(dnsNames = setOf("fixture.invalid"))))
        assertEquals(setOf(NetGuardTunnelRoute("192.0.2.9", 32)), policy.previewUdpRoutes())
        policy.replaceRules(listOf(tcp, dns.copy(destination = dns.destination.copy(port = 51883))))
        assertEquals(setOf(NetGuardTunnelRoute("192.0.2.9", 32)), policy.previewUdpRoutes())
    }

    @Test
    fun signedUdpLeaseRequiresExactLocalEndpointAndExpires() {
        val keys = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
            .generateKeyPair()
        val policy = NetGuardPolicy({ now }, trustedPolicyKey = keys.public)
        val udp = destination.copy(protocolNumber = 17)
        val rule = NetGuardRule(app, udp, requireUdpLease = true)
        val permissiveDuplicate = rule.copy(requireUdpLease = false, allowInBackground = true)
        fun install(revision: Long, rules: List<NetGuardRule>): Boolean {
            val signature = Signature.getInstance(DeviceIdentity.ALGORITHM).run {
                initSign(keys.private)
                update(NetGuardPolicy.signedPayload(revision, rules))
                sign()
            }
            return policy.installSignedRules(revision, rules, signature)
        }

        assertFalse(install(1, listOf(rule.copy(allowInBackground = true))))
        assertFalse(install(1, listOf(rule.copy(destination = destination))))
        assertFalse(install(1, listOf(rule.copy(destination = udp.copy(port = 53)))))
        assertTrue(install(1, listOf(permissiveDuplicate, rule)))
        val packet = metadata().copy(protocolNumber = 17)
        val local = NetGuardLocalEndpoint(packet.sourceAddress, checkNotNull(packet.sourcePort))
        assertEquals(NetGuardDecisionReason.DEFAULT_DENY, policy.decide(packet, app, true, true, true).reason)
        assertFalse(policy.authorizeTemporarily(app, udp, 1000, true, true, true, true))
        assertFalse(policy.authorizeTemporarily(app, udp, 1000, false, true, true, true, local))
        assertTrue(policy.authorizeTemporarily(app, udp, 1000, true, true, true, true, local))
        val granted = policy.decide(packet, app, true, true, true)
        assertEquals(NetGuardDecisionReason.ALLOWED_BY_TEMPORARY_LEASE, granted.reason)
        val flow = NetGuardFlowKey(app, NetGuardTransportTuple(local, udp), granted.ruleGeneration, granted.leaseGeneration)
        assertTrue(policy.hasTemporaryFlowAuthorization(flow))
        val firstGrant = checkNotNull(policy.exactTemporaryFlowAuthorization(app, udp, local))
        assertEquals(now + 1000, firstGrant.expiresAt)
        assertEquals(granted.leaseGeneration, firstGrant.generation)
        assertNull(policy.exactTemporaryFlowAuthorization(app, udp, local.copy(port = local.port + 1)))
        assertEquals(NetGuardDecisionReason.DEFAULT_DENY,
            policy.decide(packet.copy(sourcePort = local.port + 1), app, true, true, true).reason)
        now += 1000
        assertNull(policy.exactTemporaryFlowAuthorization(app, udp, local))
        assertFalse(policy.hasTemporaryFlowAuthorization(flow))
        assertEquals(NetGuardDecisionReason.DEFAULT_DENY, policy.decide(packet, app, true, true, true).reason)
        assertFalse(policy.authorizeTemporarily(app, udp, 1000, true, true, true, true, local, ownerDeadline = now))
        assertTrue(policy.authorizeTemporarily(app, udp, 1000, true, true, true, true, local, ownerDeadline = now + 500))
        val replacement = checkNotNull(policy.exactTemporaryFlowAuthorization(app, udp, local))
        assertEquals(now + 500, replacement.expiresAt)
        assertFalse(policy.revokeTemporaryFlow(app, udp, local, firstGrant.generation))
        assertEquals(replacement, policy.exactTemporaryFlowAuthorization(app, udp, local))
        assertTrue(policy.revokeTemporaryFlow(app, udp, local, replacement.generation))
    }

    @Test
    fun ruleReplacementInvalidatesEarlierFlowAuthorizationEvenWhenRulesMatch() {
        val rules = listOf(NetGuardRule(app, destination))
        val tuple = NetGuardTransportTuple(NetGuardLocalEndpoint("192.0.2.4", 50_000), destination)
        policy.replaceRules(rules)
        val first = policy.decide(metadata(), app, true, true, true)
        val flow = NetGuardFlowKey(app, tuple, first.ruleGeneration)
        assertTrue(first.allowed && policy.isCurrentFlow(flow))
        policy.replaceRules(rules)
        val second = policy.decide(metadata(), app, true, true, true)
        assertTrue(second.allowed)
        assertFalse(policy.isCurrentFlow(flow))
        assertTrue(policy.isCurrentFlow(flow.copy(ruleGeneration = second.ruleGeneration)))
    }

    @Test
    fun destinationRuleRequiresACompleteSameFamilyLocalEndpoint() {
        policy.replaceRules(listOf(NetGuardRule(app, destination)))
        val valid = metadata()
        assertTrue(policy.decide(valid, app, true, true, true).allowed)
        listOf(
            valid.copy(sourcePort = null),
            valid.copy(sourcePort = 0),
            valid.copy(sourceAddress = "2001:db8::1"),
            valid.copy(nonInitialFragment = true)
        ).forEach { invalid ->
            assertEquals(NetGuardDecisionReason.MALFORMED_PACKET,
                policy.decide(invalid, app, true, true, true).reason)
        }
    }

    @Test
    fun destinationLeaseSurvivesIdleCheckAndFlowRevocationClearsIt() {
        val policy = NetGuardPolicy({ 0L })
        val first = NetGuardLocalEndpoint("192.0.2.1", 45001)
        val second = first.copy(port = 45002)
        assertTrue(policy.authorizeTemporarily(app, destination, 1000, true, true, true, true))
        assertTrue(policy.hasTemporaryFlowAuthorization(app, destination, first))
        assertTrue(policy.hasTemporaryFlowAuthorization(app, destination, second))
        assertTrue(policy.revokeTemporaryFlow(app, destination, first))
        assertFalse(policy.hasTemporaryFlowAuthorization(app, destination, first))
        assertFalse(policy.hasTemporaryFlowAuthorization(app, destination, second))
        policy.replaceRules(listOf(NetGuardRule(app, destination)))
        assertFalse(policy.authorizeTemporarily(app, destination, 1000, true, true, true, true))
    }

    @Test
    fun deniesByDefaultAndRequiresReadyVpnUnlockedOwnerAndAttribution() {
        val metadata = metadata()
        assertEquals(NetGuardDecisionReason.VPN_NOT_READY,
            policy.decide(metadata, app, true, true, false).reason)
        assertEquals(NetGuardDecisionReason.OWNER_LOCKED,
            policy.decide(metadata, app, true, false, true).reason)
        assertEquals(NetGuardDecisionReason.UNATTRIBUTED_APPLICATION,
            policy.decide(metadata, null, true, true, true).reason)
        assertEquals(NetGuardDecisionReason.DEFAULT_DENY,
            policy.decide(metadata, app, true, true, true).reason)
    }

    @Test
    fun permitsOnlyExactTrustedIdentityDestinationProtocolAndPort() {
        policy.replaceRules(listOf(NetGuardRule(app, destination)))

        assertEquals(NetGuardDecisionReason.ALLOWED_BY_RULE,
            policy.decide(metadata(), app, true, true, true).reason)
        assertEquals(NetGuardDecisionReason.DEFAULT_DENY,
            policy.decide(metadata(port = 8443), app, true, true, true).reason)
        assertEquals(NetGuardDecisionReason.DEFAULT_DENY,
            policy.decide(metadata(), app.copy(signerSha256 = "b".repeat(64)), true, true, true).reason)
    }

    @Test
    fun backgroundTrafficNeedsExplicitRule() {
        policy.replaceRules(listOf(NetGuardRule(app, destination)))
        assertEquals(NetGuardDecisionReason.BACKGROUND_NOT_ALLOWED,
            policy.decide(metadata(), app, false, true, true).reason)
        policy.replaceRules(listOf(NetGuardRule(app, destination, allowInBackground = true)))
        assertEquals(NetGuardDecisionReason.ALLOWED_BY_RULE,
            policy.decide(metadata(), app, false, true, true).reason)
    }

    @Test
    fun duplicateNormalizedRulesRequireForegroundInEitherOrder() {
        val destination = NetGuardDestination(6, "2001:db8::2", 6, 443)
        val expanded = destination.copy(address = "2001:db8:0:0:0:0:0:2")
        val restrictive = NetGuardRule(app, destination)
        val permissive = NetGuardRule(app, expanded, allowInBackground = true)
        val packet = metadata().copy(ipVersion = 6, sourceAddress = "2001:db8::1", destinationAddress = expanded.address)

        for (rules in listOf(listOf(restrictive, permissive), listOf(permissive, restrictive))) {
            policy.replaceRules(rules)
            assertEquals(NetGuardDecisionReason.BACKGROUND_NOT_ALLOWED,
                policy.decide(packet, app, false, true, true).reason)
            assertEquals(NetGuardDecisionReason.ALLOWED_BY_RULE,
                policy.decide(packet, app, true, true, true).reason)
        }
    }

    @Test
    fun temporaryLeaseRequiresTrustedOwnerAndExpiresOnMonotonicDeadline() {
        assertFalse(policy.authorizeTemporarily(app, destination, 5_000, false, true, true, true))
        assertFalse(policy.authorizeTemporarily(app, destination, 5_000, true, false, true, true))
        assertFalse(policy.authorizeTemporarily(app, destination, 5_000, true, true, false, true))
        assertFalse(policy.authorizeTemporarily(app, destination, 5_000, true, true, true, false))
        assertFalse(policy.authorizeTemporarily(app, destination, 5 * 60_000L + 1, true, true, true, true))
        assertTrue(policy.authorizeTemporarily(app, destination, 5_000, true, true, true, true))
        assertEquals(NetGuardDecisionReason.BACKGROUND_NOT_ALLOWED,
            policy.decide(metadata(), app, false, true, true).reason)
        assertEquals(0, policy.activeTemporaryAuthorizationCount())
        assertTrue(policy.authorizeTemporarily(app, destination, 5_000, true, true, true, true))
        assertEquals(NetGuardDecisionReason.ALLOWED_BY_TEMPORARY_LEASE,
            policy.decide(metadata(), app, true, true, true).reason)

        now += 5_000
        assertEquals(NetGuardDecisionReason.DEFAULT_DENY,
            policy.decide(metadata(), app, true, true, true).reason)
        assertEquals(0, policy.activeTemporaryAuthorizationCount())
    }

    @Test
    fun backgroundObservationRevokesOnlyTheObservedAppsLeasesAcrossDestinations() {
        val otherDestination = destination.copy(port = 8443)
        val otherApp = app.copy(uid = app.uid + 1, packageName = "org.example.other")
        assertTrue(policy.authorizeTemporarily(app, destination, 5_000, true, true, true, true))
        assertTrue(policy.authorizeTemporarily(app, otherDestination, 5_000, true, true, true, true))
        assertTrue(policy.authorizeTemporarily(otherApp, otherDestination, 5_000, true, true, true, true))

        assertEquals(NetGuardDecisionReason.BACKGROUND_NOT_ALLOWED,
            policy.decide(metadata(), app, false, true, true).reason)
        assertEquals(NetGuardDecisionReason.DEFAULT_DENY,
            policy.decide(metadata(port = 8443), app, true, true, true).reason)
        assertEquals(NetGuardDecisionReason.ALLOWED_BY_TEMPORARY_LEASE,
            policy.decide(metadata(port = 8443), otherApp, true, true, true).reason)
    }

    @Test
    fun clockRegressionRevokesLeasesAndRejectsNewGrantsUntilRecovery() {
        val local = NetGuardLocalEndpoint("192.0.2.4", 50_000)
        assertTrue(policy.authorizeTemporarily(app, destination, 5_000, true, true, true, true, local))
        now += 1_000
        assertTrue(policy.hasTemporaryFlowAuthorization(app, destination, local))

        now -= 1
        assertFalse(policy.hasTemporaryFlowAuthorization(app, destination, local))
        assertFalse(policy.authorizeTemporarily(app, destination, 5_000, true, true, true, true))
        now += 1
        assertEquals(NetGuardDecisionReason.DEFAULT_DENY,
            policy.decide(metadata(), app, true, true, true).reason)
        assertTrue(policy.authorizeTemporarily(app, destination, 5_000, true, true, true, true))
    }

    @Test
    fun clockRegressionAlsoDeniesStandingRulesUntilRecovery() {
        policy.replaceRules(listOf(NetGuardRule(app, destination)))
        assertTrue(policy.decide(metadata(), app, true, true, true).allowed)

        now -= 1
        val decision = policy.decide(metadata(), app, true, true, true)
        assertFalse(decision.allowed)
        assertEquals(NetGuardDecisionReason.CLOCK_UNVERIFIED, decision.reason)

        now += 1
        assertTrue(policy.decide(metadata(), app, true, true, true).allowed)
    }

    @Test
    fun lockAndExplicitRevocationRemoveTemporaryExceptions() {
        assertTrue(policy.authorizeTemporarily(app, destination, 10_000, true, true, true, true))
        assertEquals(NetGuardDecisionReason.OWNER_LOCKED,
            policy.decide(metadata(), app, true, false, true).reason)
        assertEquals(0, policy.activeTemporaryAuthorizationCount())

        assertTrue(policy.authorizeTemporarily(app, destination, 10_000, true, true, true, true))
        policy.revokeAllTemporaryAuthorizations()
        assertEquals(NetGuardDecisionReason.DEFAULT_DENY,
            policy.decide(metadata(), app, true, true, true).reason)
    }

    @Test
    fun losingVpnReadinessRevokesTemporaryAuthorizationBeforeRecovery() {
        assertTrue(policy.authorizeTemporarily(app, destination, 10_000, true, true, true, true))
        assertEquals(NetGuardDecisionReason.VPN_NOT_READY,
            policy.decide(metadata(), app, true, true, false).reason)
        assertEquals(0, policy.activeTemporaryAuthorizationCount())
        assertEquals(NetGuardDecisionReason.DEFAULT_DENY,
            policy.decide(metadata(), app, true, true, true).reason)
    }

    @Test
    fun scopedLeasesMatchExactLocalTuplesAndRevokeIndependently() {
        val first = NetGuardLocalEndpoint("192.0.2.4", 50_000)
        val second = first.copy(port = 50_001)
        assertTrue(policy.authorizeTemporarily(app, destination, 1000, true, true, true, true, first))
        assertTrue(policy.authorizeTemporarily(app, destination, 2000, true, true, true, true, second))
        assertFalse(policy.authorizeTemporarily(app, destination, 1000, true, true, true, true))
        assertEquals(NetGuardDecisionReason.DEFAULT_DENY,
            policy.decide(metadata().copy(sourceAddress = "192.0.2.5"), app, true, true, true).reason)
        assertTrue(policy.revokeTemporaryFlow(app, destination, first))
        assertFalse(policy.hasTemporaryFlowAuthorization(app, destination, first))
        assertEquals(NetGuardDecisionReason.DEFAULT_DENY,
            policy.decide(metadata(), app, true, true, true).reason)
        assertEquals(NetGuardDecisionReason.ALLOWED_BY_TEMPORARY_LEASE,
            policy.decide(metadata().copy(sourcePort = second.port), app, true, true, true).reason)
        now += 2000
        assertFalse(policy.hasTemporaryFlowAuthorization(app, destination, second))
    }

    @Test
    fun scopedGrantRejectsAnOverlappingDestinationWideAuthorization() {
        val local = NetGuardLocalEndpoint("192.0.2.4", 50_000)
        assertTrue(policy.authorizeTemporarily(app, destination, 1000, true, true, true, true))
        assertFalse(policy.authorizeTemporarily(app, destination, 1000, true, true, true, true, local))
        policy.replaceRules(listOf(NetGuardRule(app, destination)))
        assertFalse(policy.authorizeTemporarily(app, destination, 1000, true, true, true, true, local))
    }

    @Test
    fun rejectsNewGrantsAtCapacityAndReusesExpiredSlotsWithoutEvictingLiveFlows() {
        val first = NetGuardLocalEndpoint("192.0.2.4", 50_000)
        for (offset in 0 until NetGuardPolicy.MAX_ACTIVE_TEMPORARY_AUTHORIZATIONS) {
            assertTrue(policy.authorizeTemporarily(app, destination, 1000, true, true, true, true,
                first.copy(port = first.port + offset)))
        }
        val extra = first.copy(port = first.port + NetGuardPolicy.MAX_ACTIVE_TEMPORARY_AUTHORIZATIONS)
        assertFalse(policy.authorizeTemporarily(app, destination, 1000, true, true, true, true, extra))
        assertTrue(policy.hasTemporaryFlowAuthorization(app, destination, first))
        assertTrue(policy.authorizeTemporarily(app, destination, 2000, true, true, true, true, first))
        now += 1000
        assertTrue(policy.authorizeTemporarily(app, destination, 1000, true, true, true, true, extra))
        assertEquals(2, policy.activeTemporaryAuthorizationCount())
    }

    @Test
    fun malformedOrNonInitialFragmentNeverPasses() {
        assertEquals(NetGuardDecisionReason.MALFORMED_PACKET,
            policy.decide(null, app, true, true, true).reason)
        val nonInitial = metadata().copy(fragmented = true, nonInitialFragment = true, destinationPort = null)
        assertEquals(NetGuardDecisionReason.MALFORMED_PACKET,
            policy.decide(nonInitial, app, true, true, true).reason)
    }

    @Test
    fun normalizesIpv6RuleAndLeaseAddressesToThePacketAddress() {
        val short = NetGuardDestination(6, "2001:DB8::2", 6, 443)
        val packet = metadata().copy(ipVersion = 6, sourceAddress = "2001:db8::1", destinationAddress = "2001:db8:0:0:0:0:0:2")
        policy.replaceRules(listOf(NetGuardRule(app, short)))
        assertEquals(NetGuardDecisionReason.ALLOWED_BY_RULE, policy.decide(packet, app, true, true, true).reason)
        policy.replaceRules(emptyList())
        assertTrue(policy.authorizeTemporarily(app, short, 1000, true, true, true, true))
        assertEquals(NetGuardDecisionReason.ALLOWED_BY_TEMPORARY_LEASE,
            policy.decide(packet, app, true, true, true).reason)
        policy.replaceRules(listOf(NetGuardRule(app, short.copy(address = "2001:db8::198.51.100.2"))))
        assertEquals(NetGuardDecisionReason.ALLOWED_BY_RULE,
            policy.decide(packet.copy(destinationAddress = "2001:db8:0:0:0:0:c633:6402"),
                app, true, true, true).reason)
    }

    @Test
    fun rejectsHostnamesAbbreviatedIpv4AndOutOfRangeOctets() {
        listOf(destination.copy(address = "127.1"), destination.copy(address = "198.51.100.256"),
            destination.copy(ipVersion = 6, address = "cafe"),
            destination.copy(ipVersion = 6, address = "::ffff:198.51.100.2"),
            destination.copy(ipVersion = 6, address = "2001::db8::2"),
            destination.copy(ipVersion = 6, address = "1:2:3:4:5:6:7::8")).forEach { invalid ->
            assertFalse(policy.authorizeTemporarily(app, invalid, 1000, true, true, true, true))
            assertEquals(NetGuardDecisionReason.MALFORMED_PACKET, policy.decide(
                metadata().copy(ipVersion = invalid.ipVersion, destinationAddress = invalid.address),
                app, true, true, true).reason)
        }
    }

    private fun metadata(port: Int = 443) = IpPacketParser.Metadata(
        ipVersion = 4,
        sourceAddress = "192.0.2.4",
        destinationAddress = destination.address,
        protocolNumber = 6,
        sourcePort = 50_000,
        destinationPort = port,
        fragmented = false,
        nonInitialFragment = false,
        packetLength = 40,
    )

    companion object {
        private val app = NetGuardAppIdentity(10_123, "org.example.app", "a".repeat(64))
        private val destination = NetGuardDestination(4, "198.51.100.2", 6, 443)
    }
}
