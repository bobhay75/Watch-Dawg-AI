package com.bobsome1.watchdawg.sensor

import android.annotation.TargetApi
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.os.Build
import android.os.Process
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
        return socketTuple(
            NetGuardLocalEndpoint(sourceAddress, sourcePort ?: return null),
            NetGuardDestination(ipVersion, destinationAddress, protocolNumber, destinationPort ?: return null),
        )
    }

    fun stillOwns(flow: NetGuardFlowKey, source: NetGuardIdentitySource): Boolean {
        if (source.sdkInt < 29) return false
        val tuple = socketTuple(flow.tuple.local, flow.tuple.remote) ?: return false
        return runCatching { source.ownerUid(tuple) == flow.app.uid }.getOrDefault(false)
    }

    private fun socketTuple(local: NetGuardLocalEndpoint, remote: NetGuardDestination): NetGuardSocketTuple? {
        if (local.port !in 1..65535 || remote.port !in 1..65535 || remote.protocolNumber !in setOf(TCP, UDP)) return null
        val localAddress = NetGuardIpLiteral.parse(local.address, remote.ipVersion) ?: return null
        val remoteAddress = NetGuardIpLiteral.parse(remote.address, remote.ipVersion) ?: return null
        return NetGuardSocketTuple(remote.protocolNumber, InetSocketAddress(localAddress, local.port),
            InetSocketAddress(remoteAddress, remote.port))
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
        // Package visibility can hide peers that share the UID. The visible package's
        // shared-user declaration therefore invalidates attribution even for a singleton result.
        if (info.applicationInfo?.uid != uid || info.sharedUserId != null) return null
        val fingerprints = SensorPackageIdentity.currentFingerprints(info)
        if (fingerprints.size != 1) return null
        return NetGuardAppIdentity(uid, info.packageName, fingerprints.single())
    }
}
