package com.bobsome1.watchdawg.sensor

import android.net.ConnectivityManager
import android.net.NetworkCapabilities

/** Reports Android's default network as seen by this process. */
internal enum class AndroidVpnPosture(val description: String) {
    VPN("Android reports a VPN on this app’s default network"),
    NON_VPN("Android reports no VPN on this app’s default network"),
    UNAVAILABLE("Unverified · Android did not report an active default network");

    companion object {
        @JvmStatic
        fun read(connectivity: ConnectivityManager): AndroidVpnPosture {
            val network = connectivity.activeNetwork ?: return UNAVAILABLE
            val capabilities = connectivity.getNetworkCapabilities(network) ?: return UNAVAILABLE
            return if (capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) VPN else NON_VPN
        }
    }
}
