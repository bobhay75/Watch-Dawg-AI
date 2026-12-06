package com.bobsome1.watchdawg.sensor

import android.annotation.TargetApi
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.os.Build
import android.os.Process
import java.net.InetAddress
import java.net.InetSocketAddress

internal enum class NetGuardAttributionState {
    ATTRIBUTED,
    UNSUPPORTED_PLATFORM,
    UNSUPPORTED_PACKET,
    OWNER_NOT_FOUND,
    SHARED_UID_AMBIGUOUS,
    PACKAGE_IDENTITY_UNAVAILABLE,
    ERROR,
}

internal data class NetGuardAttribution(
    val state: NetGuardAttributionState,
    val app: NetGuardAppIdentity? = null,
)

internal data class NetGuardSocketTuple(
    val protocol: Int,
    val local: InetSocketAddress,
    val remote: InetSocketAddress,
)

/** Internal injection seam for regression tests; production uses AndroidNetGuardIdentitySource. */
internal interface NetGuardIdentitySource {
    val sdkInt: Int
    fun ownerUid(tuple: NetGuardSocketTuple): Int
    fun identityForUid(uid: Int): NetGuardAppIdentity?
    fun hasAmbiguousUid(uid: Int): Boolean
}

internal object NetGuardFlowAttribution {
    fun resolve(metadata: IpPacketParser.Metadata?, source: NetGuardIdentitySource): NetGuardAttribution {
        if (source.sdkInt < 29) return NetGuardAttribution(NetGuardAttributionState.UNSUPPORTED_PLATFORM)
        val tuple = metadata?.toSocketTuple()
            ?: return NetGuardAttribution(NetGuardAttributionState.UNSUPPORTED_PACKET)
        return try {
            val uid = source.ownerUid(tuple)
            if (uid == Process.INVALID_UID || uid < 0) {
                NetGuardAttribution(NetGuardAttributionState.OWNER_NOT_FOUND)
            } else if (source.hasAmbiguousUid(uid)) {
                NetGuardAttribution(NetGuardAttributionState.SHARED_UID_AMBIGUOUS)
            } else {
                val identity = source.identityForUid(uid)
                if (identity == null || !identity.isWellFormed() || identity.uid != uid) {
                    NetGuardAttribution(NetGuardAttributionState.PACKAGE_IDENTITY_UNAVAILABLE)
                } else {
                    NetGuardAttribution(NetGuardAttributionState.ATTRIBUTED, identity)
                }
            }
        } catch (_: Exception) {
            // Includes PackageManager.NameNotFoundException and revocation/not-active-VPN errors.
            NetGuardAttribution(NetGuardAttributionState.ERROR)
        }
    }

    private fun IpPacketParser.Metadata.toSocketTuple(): NetGuardSocketTuple? {
        if (fragmented || ipVersion !in setOf(4, 6) || protocolNumber !in setOf(TCP, UDP)) return null
        val localPort = sourcePort?.takeIf { it in 1..65535 } ?: return null
        val remotePort = destinationPort?.takeIf { it in 1..65535 } ?: return null
        val localAddress = parseNumericAddress(sourceAddress, ipVersion) ?: return null
        val remoteAddress = parseNumericAddress(destinationAddress, ipVersion) ?: return null
        return NetGuardSocketTuple(
            // The IP protocol numbers are 6 (TCP) and 17 (UDP); use these on the packet
            // values directly instead of Android's unit-test stub constants.
            protocol = protocolNumber,
            local = InetSocketAddress(localAddress, localPort),
            remote = InetSocketAddress(remoteAddress, remotePort),
        )
    }

    private fun parseNumericAddress(text: String, ipVersion: Int): InetAddress? {
        val pattern = if (ipVersion == 4) Regex("[0-9.]+") else Regex("[0-9a-fA-F:.]+")
        if (!pattern.matches(text)) return null
        return runCatching {
            InetAddress.getByName(text).takeIf { it.address.size == (if (ipVersion == 4) 4 else 16) }
        }.getOrNull()
    }

    private const val TCP = 6
    private const val UDP = 17
}

/** Android-backed tuple ownership and installed signer lookup; call only from the active VpnService. */
internal class AndroidNetGuardIdentitySource(
    private val connectivity: ConnectivityManager,
    private val packages: PackageManager,
    override val sdkInt: Int = Build.VERSION.SDK_INT,
) : NetGuardIdentitySource {
    override fun ownerUid(tuple: NetGuardSocketTuple): Int {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return Process.INVALID_UID
        return ownerUidApi29(tuple)
    }

    @TargetApi(Build.VERSION_CODES.Q)
    private fun ownerUidApi29(tuple: NetGuardSocketTuple): Int {
        return connectivity.getConnectionOwnerUid(tuple.protocol, tuple.local, tuple.remote)
    }

    override fun hasAmbiguousUid(uid: Int): Boolean =
        packages.getPackagesForUid(uid).orEmpty().distinct().size > 1

    @Suppress("DEPRECATION")
    override fun identityForUid(uid: Int): NetGuardAppIdentity? {
        val names = packages.getPackagesForUid(uid).orEmpty().distinct()
        if (names.size != 1) return null
        val info = packages.getPackageInfo(names.single(), SensorPackageIdentity.flags())
        if (info.applicationInfo?.uid != uid) return null
        val signers = if (sdkInt >= 28) info.signingInfo?.apkContentsSigners else info.signatures
        val fingerprints = signers.orEmpty().map { DeviceIdentity.sha256Hex(it.toByteArray()) }.distinct()
        if (fingerprints.size != 1) return null
        return NetGuardAppIdentity(uid, info.packageName, fingerprints.single())
    }
}
