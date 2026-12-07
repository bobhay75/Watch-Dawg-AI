package com.bobsome1.watchdawg.sensor

import android.content.Context
import android.os.SystemClock
import android.util.AtomicFile
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileNotFoundException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

/** Owner-approved verification material stored locally outside Android backups. */
internal class NetGuardPolicyTrust(context: Context) {
    data class Enrollment @JvmOverloads constructor(
        val key: ECPublicKey,
        val minimumRevision: Long,
        val lockedMinimum: Boolean = false,
        val acceptedPolicy: AcceptedPolicy? = null,
    ) {
        val fingerprint get() = DeviceIdentity.sha256Hex(key.encoded)
    }

    data class AcceptedPolicy(val revision: Long, val payloadFingerprint: String)

    data class ReviewedPolicy(
        val signerFingerprint: String,
        val minimumRevision: Long,
        val previousRevision: Long?,
        val revision: Long,
        val payloadFingerprint: String,
    )

    data class VpnPlan(
        val signerFingerprint: String,
        val minimumRevision: Long,
        val revision: Long,
        val payloadFingerprint: String,
        val scope: NetGuardTunnelScope,
        val previewUdpRoutes: Set<NetGuardTunnelRoute>,
        val tcpProbeDestination: NetGuardDestination?,
    )

    data class ResetReview(
        val signerFingerprint: String,
        val currentMinimum: Long,
        val stagedRevision: Long?,
        val integrityError: Boolean,
        val replacementMinimum: Long,
    )

    private val base = File(context.noBackupFilesDir, "deep-sentinel-netguard-trust-v1")
    private val file = AtomicFile(base)
    private val rules = File(context.noBackupFilesDir, "deep-sentinel-netguard-rules-v1")

    fun read(): Enrollment? = synchronized(lock) {
        try {
            DataInputStream(file.openRead()).use { stream ->
                val format = stream.readInt()
                check(format == FORMAT || format == RECOVERY_FORMAT || format == RECEIPT_FORMAT) {
                    "Invalid NetGuard enrollment format"
                }
                val revision = stream.readLong()
                val size = stream.readInt()
                check(size in 1..MAX_DER_BYTES)
                val der = ByteArray(size).also(stream::readFully)
                val locked = when (format) {
                    RECEIPT_FORMAT -> stream.readUnsignedByte().also { check(it in 0..1) } == 1
                    else -> format == RECOVERY_FORMAT
                }
                val receipt = if (format == RECEIPT_FORMAT) {
                    val acceptedRevision = stream.readLong()
                    val fingerprint = ByteArray(64).also(stream::readFully).toString(Charsets.US_ASCII)
                    check(acceptedRevision >= revision && fingerprint.matches(PAYLOAD_FINGERPRINT))
                    AcceptedPolicy(acceptedRevision, fingerprint)
                } else null
                check(stream.read() == -1)
                decode(der, revision).copy(lockedMinimum = locked, acceptedPolicy = receipt)
            }
        } catch (missing: FileNotFoundException) {
            val absent = listOf(base, File(base.path + ".bak"), File(base.path + ".new")).all {
                Files.notExists(it.toPath(), LinkOption.NOFOLLOW_LINKS)
            }
            if (!absent) throw missing
            null
        }
    }

    @JvmOverloads
    fun enroll(enrollment: Enrollment, isAuthorized: () -> Boolean = { true }) = synchronized(lock) {
        check(read() == null) { "A NetGuard policy signer is already enrolled" }
        check(isAuthorized()) { "The owner review expired" }
        write(enrollment.copy(lockedMinimum = false, acceptedPolicy = null))
    }

    @JvmOverloads
    fun replaceBeforeImport(expected: Enrollment, replacement: Enrollment,
        isAuthorized: () -> Boolean = { true }) = synchronized(lock) {
        val current = checkNotNull(read())
        check(current.fingerprint == expected.fingerprint && current.minimumRevision == expected.minimumRevision &&
            current.lockedMinimum == expected.lockedMinimum) { "The enrolled signer changed before confirmation" }
        check(openVerifiedStore(current).verifiedRevision() == null) { "A policy has already been staged" }
        check(!current.lockedMinimum || replacement.minimumRevision >= current.minimumRevision) {
            "A recovered revision floor cannot be lowered"
        }
        check(isAuthorized()) { "The owner review expired" }
        write(replacement.copy(lockedMinimum = current.lockedMinimum, acceptedPolicy = null))
    }

    private fun write(enrollment: Enrollment) {
        val checked = decode(enrollment.key.encoded, enrollment.minimumRevision)
            .copy(lockedMinimum = enrollment.lockedMinimum, acceptedPolicy = enrollment.acceptedPolicy)
        val raw = file.startWrite()
        try {
            val stream = DataOutputStream(raw)
            val receipt = checked.acceptedPolicy
            stream.writeInt(when {
                receipt != null -> RECEIPT_FORMAT
                checked.lockedMinimum -> RECOVERY_FORMAT
                else -> FORMAT
            })
            stream.writeLong(checked.minimumRevision)
            stream.writeInt(checked.key.encoded.size)
            stream.write(checked.key.encoded)
            if (receipt != null) {
                check(receipt.revision >= checked.minimumRevision &&
                    receipt.payloadFingerprint.matches(PAYLOAD_FINGERPRINT))
                stream.writeBoolean(checked.lockedMinimum)
                stream.writeLong(receipt.revision)
                stream.write(receipt.payloadFingerprint.toByteArray(Charsets.US_ASCII))
            }
            stream.flush()
            raw.fd.sync()
            file.finishWrite(raw)
        } catch (failure: Exception) {
            file.failWrite(raw)
            throw failure
        }
        val stored = checkNotNull(read())
        check(stored.minimumRevision == checked.minimumRevision && stored.fingerprint == checked.fingerprint &&
            stored.lockedMinimum == checked.lockedMinimum && stored.acceptedPolicy == checked.acceptedPolicy)
    }

    fun reviewPolicy(expected: Enrollment, payload: ByteArray, signature: ByteArray): ReviewedPolicy? = synchronized(lock) {
        val enrolled = read() ?: return null
        if (enrolled.fingerprint != expected.fingerprint || enrolled.minimumRevision != expected.minimumRevision) return null
        if (payload.size !in 1..NetGuardPolicy.MAX_SIGNED_PAYLOAD_BYTES) return null
        val stable = payload.copyOf()
        val store = openVerifiedStore(enrolled)
        val previous = store.verifiedRevision()
        val revision = store.reviewRevision(stable, signature) ?: return null
        ReviewedPolicy(enrolled.fingerprint, enrolled.minimumRevision, previous, revision, DeviceIdentity.sha256Hex(stable))
    }

    @JvmOverloads
    fun importPolicy(review: ReviewedPolicy, payload: ByteArray, signature: ByteArray,
        isAuthorized: () -> Boolean = { true }): Long? = synchronized(lock) {
        if (payload.size !in 1..NetGuardPolicy.MAX_SIGNED_PAYLOAD_BYTES) return null
        if (signature.size !in 1..NetGuardPolicy.MAX_SIGNATURE_BYTES) return null
        val stable = payload.copyOf()
        val stableSignature = signature.copyOf()
        if (DeviceIdentity.sha256Hex(stable) != review.payloadFingerprint) return null
        val enrolled = read() ?: return null
        if (enrolled.fingerprint != review.signerFingerprint || enrolled.minimumRevision != review.minimumRevision) return null
        val store = openVerifiedStore(enrolled)
        if (store.verifiedRevision() != review.previousRevision ||
            store.reviewRevision(stable, stableSignature) != review.revision
        ) return null
        if (!isAuthorized()) return null
        policyChangeGeneration++
        // A torn write must block the prior snapshot instead of restoring superseded rules.
        write(enrolled.copy(acceptedPolicy = AcceptedPolicy(review.revision, review.payloadFingerprint)))
        if (!store.install(stable, stableSignature)) return null
        openVerifiedStore(checkNotNull(read())).verifiedRevision()
    }

    /** The owner supplies a new floor from their trusted signing records. */
    fun reviewReset(expected: Enrollment, replacementMinimum: Long): ResetReview? = synchronized(lock) {
        val enrolled = read() ?: return null
        if (enrolled.fingerprint != expected.fingerprint || enrolled.minimumRevision != expected.minimumRevision) return null
        if (replacementMinimum <= enrolled.minimumRevision ||
            replacementMinimum <= (enrolled.acceptedPolicy?.revision ?: 0L)
        ) return null
        val staged = runCatching { openVerifiedStore(enrolled).verifiedRevision() }
        val revision = staged.getOrNull()
        if (staged.isSuccess && (revision == null || replacementMinimum <= revision)) return null
        ResetReview(enrolled.fingerprint, enrolled.minimumRevision, revision, staged.isFailure, replacementMinimum)
    }

    @JvmOverloads
    fun resetStagedPolicy(review: ResetReview, isAuthorized: () -> Boolean = { true }): Boolean = synchronized(lock) {
        val enrolled = read() ?: return false
        if (reviewReset(enrolled, review.replacementMinimum) != review) return false
        if (!isAuthorized()) return false
        // Commit the higher floor before removing the policy. An interrupted reset fails closed.
        policyChangeGeneration++
        write(enrolled.copy(
            minimumRevision = review.replacementMinimum, lockedMinimum = true, acceptedPolicy = null
        ))
        AtomicFile(rules).delete()
        openVerifiedStore(checkNotNull(read())).verifiedRevision() == null
    }

    /** The signed revision remains visible even when its VPN plan cannot be used. */
    fun reviewVpnPlan(identity: NetGuardIdentitySource): Pair<Long, VpnPlan?>? = synchronized(lock) {
        loadVpnSnapshot(identity)?.let { (store, plan) -> checkNotNull(store.verifiedRevision()) to plan }
    }

    /** Call after authentication and Android consent. Discard the request if the plan changed. */
    fun loadReviewedVpnStore(expected: VpnPlan, identity: NetGuardIdentitySource): NetGuardPolicyStore? =
        synchronized(lock) {
            val (store, current) = loadVpnSnapshot(identity) ?: return null
            store.takeIf { current == expected }
        }

    private fun loadVpnSnapshot(identity: NetGuardIdentitySource): Pair<NetGuardPolicyStore, VpnPlan?>? {
        val enrollment = read() ?: return null
        val store = openVerifiedStore(enrollment)
        val policy = store.verifiedPolicy() ?: return null
        val scope = policy.tunnelScope(identity) ?: return store to null
        val plan = VpnPlan(enrollment.fingerprint, enrollment.minimumRevision,
            policy.acceptedSignedRevision(), checkNotNull(store.verifiedPayloadFingerprint()), scope,
            policy.previewUdpRoutes(), policy.previewTcpProbeRule()?.destination)
        return store to plan
    }

    /** A fresh engine with verified standing rules and no temporary grants. */
    fun loadStagedPolicy(): NetGuardPolicy? = synchronized(lock) {
        val enrolled = read() ?: return null
        openVerifiedStore(enrolled).verifiedPolicy()
    }

    fun stagedRevision(): Long? = loadStagedPolicy()?.acceptedSignedRevision()
    private fun openVerifiedStore(enrollment: Enrollment): NetGuardPolicyStore {
        val store = NetGuardPolicyStore(rules, NetGuardPolicy(SystemClock::elapsedRealtime,
            trustedPolicyKey = enrollment.key, minimumSignedRevision = enrollment.minimumRevision))
        enrollment.acceptedPolicy?.let { receipt ->
            check(store.verifiedRevision() == receipt.revision &&
                store.verifiedPayloadFingerprint() == receipt.payloadFingerprint) {
                "The staged NetGuard policy does not match the accepted snapshot"
            }
        }
        return store
    }

    companion object {
        private val lock = Any()
        @Volatile var policyChangeGeneration = 0L
            private set
        private const val FORMAT = 0x57445431
        private const val RECOVERY_FORMAT = 0x57445432
        private const val RECEIPT_FORMAT = 0x57445433
        private val PAYLOAD_FINGERPRINT = Regex("[a-f0-9]{64}")
        private const val MAX_DER_BYTES = 128

        fun parse(base64: String, minimumRevision: Long): Enrollment {
            require(base64.length in 1..172)
            return decode(Base64.getDecoder().decode(base64), minimumRevision)
        }

        private fun decode(der: ByteArray, revision: Long): Enrollment {
            require(revision > 0 && der.size in 1..MAX_DER_BYTES)
            val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(der)) as ECPublicKey
            val p256 = AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }
                .getParameterSpec(ECParameterSpec::class.java)
            val actual = key.params
            require(key.encoded.contentEquals(der) && actual.curve == p256.curve &&
                actual.generator == p256.generator && actual.order == p256.order && actual.cofactor == p256.cofactor)
            return Enrollment(key, revision)
        }
    }
}
