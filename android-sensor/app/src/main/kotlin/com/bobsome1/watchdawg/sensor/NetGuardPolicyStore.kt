package com.bobsome1.watchdawg.sensor

import android.util.AtomicFile
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption

/** The VPN controller owns one instance and one policy engine for this app-private file. */
internal class NetGuardPolicyStore(private val base: File, private val policy: NetGuardPolicy) {
    private val file = AtomicFile(base)
    private enum class State { UNREAD, EMPTY, LOADED, UNAVAILABLE }
    private var state = State.UNREAD
    private var payloadFingerprint: String? = null

    @Synchronized
    fun restore(): Boolean {
        if (state == State.UNREAD) {
            val snapshot = read()
            state = when {
                snapshot != null && policy.installEncodedSignedRules(snapshot.payload, snapshot.signature) -> {
                    payloadFingerprint = DeviceIdentity.sha256Hex(snapshot.payload)
                    State.LOADED
                }
                snapshot == null && confirmedAbsent() -> State.EMPTY
                else -> State.UNAVAILABLE
            }
        }
        return state == State.LOADED
    }

    @Synchronized
    fun verifiedPolicy(): NetGuardPolicy? {
        if (restore()) return policy
        check(state == State.EMPTY) { "The staged NetGuard policy could not be verified" }
        return null
    }

    @Synchronized
    fun verifiedPayloadFingerprint(): String? {
        verifiedPolicy() ?: return null
        return checkNotNull(payloadFingerprint)
    }

    @Synchronized
    fun verifiedRevision(): Long? = verifiedPolicy()?.acceptedSignedRevision()

    @Synchronized
    fun reviewRevision(payload: ByteArray, signature: ByteArray): Long? {
        verifiedRevision()
        return policy.reviewEncodedRevision(payload, signature)
    }

    @Synchronized
    fun install(payload: ByteArray, signature: ByteArray): Boolean {
        restore()
        if (state == State.UNAVAILABLE) return false
        return policy.installEncodedSignedRules(payload, signature) { verifiedPayload, verifiedSignature ->
            val committed = write(verifiedPayload, verifiedSignature)
            payloadFingerprint = if (committed) DeviceIdentity.sha256Hex(verifiedPayload) else null
            state = if (committed) State.LOADED else State.UNAVAILABLE
            committed
        }
    }

    private fun confirmedAbsent(): Boolean =
        listOf(base, File(base.path + ".bak"), File(base.path + ".new")).all {
            Files.notExists(it.toPath(), LinkOption.NOFOLLOW_LINKS)
        }

    private data class Snapshot(val payload: ByteArray, val signature: ByteArray)

    private fun read(): Snapshot? {
        return try {
            DataInputStream(file.openRead()).use { input ->
                if (input.readInt() != FORMAT) return null
                val payloadSize = input.readInt()
                val signatureSize = input.readInt()
                if (payloadSize !in 1..NetGuardPolicy.MAX_SIGNED_PAYLOAD_BYTES ||
                    signatureSize !in 1..NetGuardPolicy.MAX_SIGNATURE_BYTES
                ) return null
                val payload = ByteArray(payloadSize).also { input.readFully(it) }
                val signature = ByteArray(signatureSize).also { input.readFully(it) }
                if (input.read() != -1) return null
                Snapshot(payload, signature)
            }
        } catch (_: IOException) {
            null
        }
    }

    private fun write(payload: ByteArray, signature: ByteArray): Boolean {
        val output = try {
            file.startWrite()
        } catch (_: IOException) {
            return false
        }
        try {
            val data = DataOutputStream(output)
            data.writeInt(FORMAT)
            data.writeInt(payload.size)
            data.writeInt(signature.size)
            data.write(payload)
            data.write(signature)
            data.flush()
            output.fd.sync()
            file.finishWrite(output)
        } catch (_: IOException) {
            file.failWrite(output)
            return false
        }
        val committed = read() ?: return false
        return committed.payload.contentEquals(payload) && committed.signature.contentEquals(signature)
    }

    private companion object {
        const val FORMAT = 0x57445031 // WDP1
    }
}
