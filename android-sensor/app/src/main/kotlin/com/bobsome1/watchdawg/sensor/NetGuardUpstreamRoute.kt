package com.bobsome1.watchdawg.sensor

import android.net.LinkAddress
import android.net.LinkProperties
import android.net.RouteInfo
import com.bobsome1.watchdawg.netguard.AndroidUpstreamRoute
import java.net.InetAddress

/** Captures Android's upstream route and source-address state for one destination. */
@ConsistentCopyVisibility
internal data class NetGuardUpstreamRoute private constructor(
    val peer: InetAddress,
    private val routes: Set<RouteInfo>,
    private val interfaceName: String?,
    private val addresses: Set<LinkAddress>,
) {
    companion object {
        @JvmStatic
        fun capture(links: LinkProperties?, peer: InetAddress): NetGuardUpstreamRoute? {
            if (links == null) return null
            val routes = AndroidUpstreamRoute.matchingRoutes(links, peer)
            if (routes.isEmpty()) return null
            val addresses = links.linkAddresses.filterTo(mutableSetOf()) {
                it.address.address.size == peer.address.size
            }
            return NetGuardUpstreamRoute(peer, routes, links.interfaceName, addresses)
        }
    }
}
