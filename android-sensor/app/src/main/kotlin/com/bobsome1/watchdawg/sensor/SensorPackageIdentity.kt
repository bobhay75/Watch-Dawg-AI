package com.bobsome1.watchdawg.sensor

import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build

/** Formats PackageManager metadata for the current Android user’s permission review. */
internal object SensorPackageIdentity {
    @Suppress("DEPRECATION")
    fun flags(): Int = if (Build.VERSION.SDK_INT >= 28) {
        PackageManager.GET_SIGNING_CERTIFICATES
    } else {
        PackageManager.GET_SIGNATURES
    }

    @Suppress("DEPRECATION")
    fun currentFingerprints(info: PackageInfo): List<String> {
        val signers = if (Build.VERSION.SDK_INT >= 28) {
            info.signingInfo?.apkContentsSigners
        } else {
            info.signatures
        }
        return signers.orEmpty().map { DeviceIdentity.sha256Hex(it.toByteArray()) }
            .distinct().sorted()
    }

    fun describe(info: PackageInfo): String {
        val uid = info.applicationInfo?.uid?.takeIf { it >= 0 }?.toString() ?: "unavailable"
        return buildString {
            append(info.packageName)
            append("\nUID: ")
            append(uid)
            append("\nSigner SHA-256: ")
            append(currentFingerprints(info).joinToString("\n").ifEmpty { "unavailable" })
        }
    }
}
