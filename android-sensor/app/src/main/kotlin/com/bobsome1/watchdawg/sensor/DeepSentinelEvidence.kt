package com.bobsome1.watchdawg.sensor

import android.content.Context
import android.os.SystemClock
import android.provider.Settings
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import org.json.JSONTokener
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Owner-triggered, local evidence. This schema cannot carry free text or content. */
internal object DeepSentinelEvidence {
    const val MAX_RECORDS = 128
    private const val DEFAULT_RETENTION = 32
    private const val MAX_BYTES = 64 * 1024
    private const val KEY_ALIAS = "watchdawg.deep-sentinel.evidence.v1"
    private const val FILE_NAME = "deep-sentinel-evidence-v1"
    private const val KEY_STORE = "AndroidKeyStore"
    private const val IV_BYTES = 12
    private val format = "watchdawg.deep-sentinel.posture.v1"

    data class Posture(val credentialConfigured: Boolean, val accessibilityServices: Int, val deviceAdmins: Int) {
        init {
            require(accessibilityServices >= 0 && deviceAdmins >= 0)
        }
    }

    data class CaptureClock(val bootCount: Int, val elapsedMillis: Long) {
        init {
            require(bootCount >= 0 && elapsedMillis >= 0)
        }

        fun fields() = mapOf("boot_count" to bootCount, "elapsed_ms" to elapsedMillis)
    }

    enum class ContainmentObservation(val value: String, val label: String) {
        SUSPENDED("suspended", "Android reported the selected app suspended"),
        AVAILABLE("available", "Android reported the selected app available"),
    }

    data class Record(
        val sequence: Long,
        val recordedAtMillis: Long,
        val policyVersion: Int,
        val posture: Posture,
        val previousHash: String,
        val captureClock: CaptureClock? = null,
        val containment: ContainmentObservation? = null,
    ) {
        fun fields() = mapOf(
            "sequence" to sequence,
            "recorded_at_ms" to recordedAtMillis,
            "policy_version" to policyVersion,
            "credential_configured" to posture.credentialConfigured,
            "accessibility_services" to posture.accessibilityServices,
            "device_admins" to posture.deviceAdmins,
            "previous_hash" to previousHash,
        ) + containment?.let { mapOf("managed_containment" to it.value) }.orEmpty()

        fun hash() = DeviceIdentity.sha256Hex(CanonicalJson.encode(fields()).toByteArray())
    }

    private data class Journal(val records: List<Record>, val retention: Int)

    @JvmOverloads
    @Synchronized
    fun append(context: Context, posture: Posture, containment: ContainmentObservation? = null,
        isAuthorized: () -> Boolean = { true }): Record {
        val journal = read(context)
        val records = journal.records
        val last = records.lastOrNull()
        val recordedAt = System.currentTimeMillis()
        check(recordedAt > 0) { "Device clock unavailable" }
        val bootCount = runCatching {
            Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT, -1)
        }.getOrDefault(-1)
        val record = Record(
            Math.addExact(last?.sequence ?: 0, 1),
            recordedAt,
            1,
            posture,
            last?.hash() ?: "0".repeat(64),
            if (bootCount >= 0) CaptureClock(bootCount, SystemClock.elapsedRealtime()) else null,
            containment,
        )
        write(file(context), journal.copy(records = (records + record).takeLast(journal.retention)), isAuthorized)
        return record
    }

    data class Status(val retention: Int, val hasRecords: Boolean)

    @Synchronized
    fun status(context: Context): Status {
        val journal = read(context)
        return Status(journal.retention, journal.records.isNotEmpty())
    }

    @Synchronized
    fun history(context: Context): List<Record> = read(context).records

    @JvmOverloads
    @Synchronized
    fun retain(context: Context, retention: Int, isAuthorized: () -> Boolean = { true }) {
        require(retention in 1..MAX_RECORDS)
        val journal = read(context)
        val retained = Journal(journal.records.takeLast(retention), retention)
        if (journal != retained) write(file(context), retained, isAuthorized)
    }

    @Synchronized
    fun eraseHistory(context: Context, isAuthorized: () -> Boolean) {
        val journal = read(context)
        if (journal.records.isNotEmpty()) {
            write(file(context), journal.copy(records = emptyList()), isAuthorized)
        }
    }

    @Synchronized
    fun signedExport(context: Context): ByteArray? {
        val records = read(context).records
        if (records.isEmpty()) return null
        val payload = CanonicalJson.encode(
            mapOf(
                "format" to if (records.any { it.containment != null }) "watchdawg.deep-sentinel.posture.v2" else format,
                "records" to records.map { it.fields() + ("hash" to it.hash()) },
            )
        ).toByteArray()
        return CanonicalJson.encode(
            mapOf(
                "algorithm" to DeviceIdentity.ALGORITHM,
                "key_id" to DeviceIdentity.keyId(),
                "public_key_der_base64" to base64(DeviceIdentity.publicKey().encoded),
                "signed_payload" to base64(payload),
                "signature" to base64(DeviceIdentity.sign(payload)),
            )
        ).toByteArray()
    }

    private fun file(context: Context) = File(context.noBackupFilesDir, FILE_NAME)

    private fun legacyRetention(context: Context): Int =
        context.getSharedPreferences("deep-sentinel-evidence", Context.MODE_PRIVATE)
            .getInt("retention", DEFAULT_RETENTION).takeIf { it in 1..MAX_RECORDS } ?: DEFAULT_RETENTION

    private fun read(context: Context): Journal {
        val encrypted = DurableFile.read(file(context), MAX_BYTES)
            ?: return Journal(emptyList(), legacyRetention(context))
        require(encrypted.size > IV_BYTES + 16)
        val parameters = GCMParameterSpec(128, encrypted.copyOfRange(0, IV_BYTES))
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key(create = false), parameters)
        cipher.updateAAD(format.toByteArray())
        val payload = cipher.doFinal(encrypted, IV_BYTES, encrypted.size - IV_BYTES)
        val decoded = JSONTokener(payload.toString(Charsets.UTF_8)).nextValue()
        val (json, retention) = when (decoded) {
            is JSONArray -> {
                require(decoded.length() in 1..MAX_RECORDS)
                decoded to legacyRetention(context)
            }
            is JSONObject -> {
                val limit = decoded.getInt("retention")
                require(limit in 1..MAX_RECORDS)
                val records = decoded.getJSONArray("records")
                require(records.length() <= limit)
                records to limit
            }
            else -> error("Invalid evidence journal")
        }
        val records = (0 until json.length()).map { decode(json.getJSONObject(it)) }
        verifyChain(records)
        return Journal(records, retention)
    }

    private fun decode(json: JSONObject): Record {
        val record = Record(
            json.getLong("sequence"),
            json.getLong("recorded_at_ms"),
            json.getInt("policy_version"),
            Posture(
                json.getBoolean("credential_configured"),
                json.getInt("accessibility_services"),
                json.getInt("device_admins"),
            ),
            json.getString("previous_hash"),
            if (json.has("boot_count") || json.has("elapsed_ms")) {
                CaptureClock(json.getInt("boot_count"), json.getLong("elapsed_ms"))
            } else null,
            if (json.has("managed_containment")) {
                val value = json.getString("managed_containment")
                ContainmentObservation.entries.single { it.value == value }
            } else null,
        )
        require(record.hash() == json.getString("hash"))
        return record
    }

    internal fun verifyChain(records: List<Record>) {
        var previous: Record? = null
        val zeroHash = "0".repeat(64)
        for (record in records) {
            require(record.sequence > 0 && record.recordedAtMillis > 0 && record.policyVersion == 1)
            require(record.previousHash.matches(Regex("[a-f0-9]{64}")))
            require((record.sequence == 1L) == (record.previousHash == zeroHash))
            previous?.let {
                require(record.sequence == Math.addExact(it.sequence, 1))
                require(record.previousHash == it.hash())
            }
            previous = record
        }
    }

    private fun write(file: File, journal: Journal, isAuthorized: () -> Boolean) {
        val payload = CanonicalJson.encode(
            mapOf(
                "retention" to journal.retention,
                "records" to journal.records.map { record ->
                    record.fields() + ("hash" to record.hash()) + record.captureClock?.fields().orEmpty()
                },
            ),
        ).toByteArray()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key(create = true))
        cipher.updateAAD(format.toByteArray())
        require(cipher.iv.size == IV_BYTES)
        val encrypted = cipher.iv + cipher.doFinal(payload)
        require(encrypted.size <= MAX_BYTES)
        DurableFile.replace(file, encrypted) {
            check(isAuthorized()) { "The owner review expired" }
        }
    }

    private fun key(create: Boolean): SecretKey {
        val store = KeyStore.getInstance(KEY_STORE).apply { load(null) }
        (store.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }
        check(create) { "Evidence key unavailable" }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEY_STORE).run {
            init(KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .build())
            generateKey()
        }
    }

    private fun base64(bytes: ByteArray) = Base64.encodeToString(bytes, Base64.NO_WRAP)
}
