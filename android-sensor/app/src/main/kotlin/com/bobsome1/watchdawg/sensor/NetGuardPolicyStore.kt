package com.bobsome1.watchdawg.sensor

import android.util.AtomicFile
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.IOException

/** The VPN controller owns one instance and one policy engine for this app-private file. */
internal class NetGuardPolicyStore(file: File, private val policy: NetGuardPolicy) {
    private val file = AtomicFile(file)
    private var restoreAttempted = false

    @Synchronized
    fun restore(): Boolean {
        restoreAttempted = true
        val snapshot = read() ?: return false
        return policy.installEncodedSignedRules(snapshot.payload, snapshot.signature)
    }

    @Synchronized
    fun install(payload: ByteArray, signature: ByteArray): Boolean {
        if (!restoreAttempted) restore()
        return policy.installEncodedSignedRules(payload, signature) { verifiedPayload, verifiedSignature ->
            val committed = write(verifiedPayload, verifiedSignature)
            if (!committed) restoreAttempted = false
            committed
        }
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
