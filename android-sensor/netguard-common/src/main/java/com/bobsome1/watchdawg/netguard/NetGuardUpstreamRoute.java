package com.bobsome1.watchdawg.netguard;

import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.RouteInfo;

import java.net.InetAddress;
import java.util.HashSet;
import java.util.Objects;
import java.util.Set;

/** Captures Android's upstream route and source-address state for one destination. */
public final class NetGuardUpstreamRoute {
    private final InetAddress peer;
    private final Set<RouteInfo> routes;
    private final String interfaceName;
    private final Set<LinkAddress> addresses;

    private NetGuardUpstreamRoute(InetAddress peer, Set<RouteInfo> routes,
            String interfaceName, Set<LinkAddress> addresses) {
        this.peer = peer;
        this.routes = routes;
        this.interfaceName = interfaceName;
        this.addresses = addresses;
    }

    public InetAddress getPeer() {
        return peer;
    }

    public boolean isCurrent(ConnectivityManager connectivity, Network upstream) {
        return AndroidUpstreamRoute.isUsableNetwork(connectivity.getNetworkCapabilities(upstream))
                && equals(capture(connectivity.getLinkProperties(upstream), peer));
    }

    public static NetGuardUpstreamRoute capture(LinkProperties links, InetAddress peer) {
        if (links == null) return null;
        Set<RouteInfo> routes = AndroidUpstreamRoute.matchingRoutes(links, peer);
        if (routes.isEmpty()) return null;
        Set<LinkAddress> addresses = new HashSet<>();
        int addressLength = peer.getAddress().length;
        for (LinkAddress address : links.getLinkAddresses()) {
            if (address.getAddress().getAddress().length == addressLength) addresses.add(address);
        }
        return new NetGuardUpstreamRoute(peer, routes, links.getInterfaceName(), addresses);
    }

    @Override
    public boolean equals(Object other) {
        if (!(other instanceof NetGuardUpstreamRoute)) return false;
        NetGuardUpstreamRoute snapshot = (NetGuardUpstreamRoute) other;
        return peer.equals(snapshot.peer) && routes.equals(snapshot.routes)
                && Objects.equals(interfaceName, snapshot.interfaceName)
                && addresses.equals(snapshot.addresses);
    }

    @Override
    public int hashCode() {
        return Objects.hash(peer, routes, interfaceName, addresses);
    }
}
