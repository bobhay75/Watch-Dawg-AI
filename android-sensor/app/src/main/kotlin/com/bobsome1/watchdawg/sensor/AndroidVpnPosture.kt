package com.bobsome1.watchdawg.sensor

import android.net.ConnectivityManager
import android.net.NetworkCapabilities

/** Reports Android's default network as seen by this process. */
internal enum class AndroidVpnPosture(val description: String) {
    VPN("Android reports a VPN on this app’s default network"),
    NON_VPN("Android reports no VPN on this app’s default network"),
    BLOCKED("Monitoring only · Android reports this app is blocked on the default network"),
    UNAVAILABLE("Unverified · Android did not report an active default network");

    companion object {
        @JvmStatic
        fun read(connectivity: ConnectivityManager): AndroidVpnPosture {
            val network = connectivity.activeNetwork ?: return UNAVAILABLE
            return fromCapabilities(connectivity.getNetworkCapabilities(network) ?: return UNAVAILABLE)
        }

        fun fromCapabilities(capabilities: NetworkCapabilities): AndroidVpnPosture =
            if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) VPN else NON_VPN
    }
}
