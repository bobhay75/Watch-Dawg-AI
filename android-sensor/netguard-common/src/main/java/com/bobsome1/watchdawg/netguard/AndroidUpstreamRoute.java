package com.bobsome1.watchdawg.netguard;

import android.net.LinkProperties;
import android.net.RouteInfo;
import android.os.Build;

import java.net.InetAddress;

/** Checks the most specific route Android reports for a numeric upstream peer. */
public final class AndroidUpstreamRoute {
    private AndroidUpstreamRoute() {}

    public static boolean hasUsableRoute(LinkProperties links, InetAddress peer) {
        if (links == null) return false;
        int longestPrefix = -1;
        boolean usable = false;
        for (RouteInfo route : links.getRoutes()) {
            int prefix = route.getDestination().getPrefixLength();
            if (prefix < longestPrefix || !route.matches(peer)) continue;
            // Older platform versions use Android's legacy route view.
            boolean unicast = Build.VERSION.SDK_INT < 33 || route.getType() == RouteInfo.RTN_UNICAST;
            usable = prefix > longestPrefix ? unicast : usable && unicast;
            longestPrefix = prefix;
        }
        return usable;
    }
}
