package com.bobsome1.watchdawg.netguard;

import android.net.LinkProperties;
import android.net.NetworkCapabilities;
import android.net.RouteInfo;
import android.os.Build;

import java.net.InetAddress;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/** Checks the most specific route Android reports for a numeric upstream peer. */
public final class AndroidUpstreamRoute {
    private AndroidUpstreamRoute() {}

    public static boolean isUsableNetwork(NetworkCapabilities capabilities) {
        return capabilities != null
                && capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                && capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                && (Build.VERSION.SDK_INT < 28
                    || capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED));
    }

    public static boolean hasUsableRoute(LinkProperties links, InetAddress peer) {
        return !matchingRoutes(links, peer).isEmpty();
    }

    public static Set<RouteInfo> matchingRoutes(LinkProperties links, InetAddress peer) {
        if (links == null) return Collections.emptySet();
        int longestPrefix = -1;
        Set<RouteInfo> matches = new HashSet<>();
        for (RouteInfo route : links.getRoutes()) {
            int prefix = route.getDestination().getPrefixLength();
            if (prefix < longestPrefix || !route.matches(peer)) continue;
            if (prefix > longestPrefix) matches.clear();
            matches.add(route);
            longestPrefix = prefix;
        }
        // Older platform versions use Android's legacy route view.
        if (Build.VERSION.SDK_INT >= 33) {
            for (RouteInfo route : matches) {
                if (route.getType() != RouteInfo.RTN_UNICAST) return Collections.emptySet();
            }
        }
        return Collections.unmodifiableSet(matches);
    }
}
