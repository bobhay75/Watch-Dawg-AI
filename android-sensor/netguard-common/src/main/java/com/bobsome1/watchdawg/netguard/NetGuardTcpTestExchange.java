package com.bobsome1.watchdawg.netguard;

import android.net.ConnectivityManager;
import android.net.Network;
import android.os.SystemClock;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.function.BooleanSupplier;
import java.util.function.Predicate;

/** A single synthetic request and reply for validating the protected TCP path. */
public final class NetGuardTcpTestExchange {
    private static final byte[] REQUEST = "NETGUARD-TCP".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] REPLY = "NETGUARD-TCP-RETURN".getBytes(StandardCharsets.US_ASCII);

    private NetGuardTcpTestExchange() {}

    public static byte[] request() {
        return REQUEST.clone();
    }

    public static byte[] reply() {
        return REPLY.clone();
    }

    /**
     * Relays to one numeric peer over the Android network and route verified for this session.
     * The caller supplies the original authorization deadline and owns both sockets.
     */
    public static void relayOnNetwork(Socket control, Socket upstream, InetSocketAddress peer, long deadline,
            BooleanSupplier authorized, Predicate<Socket> protect, ConnectivityManager connectivity, Network network)
            throws IOException {
        if (peer.isUnresolved() || !authorized.getAsBoolean()) return;
        NetGuardUpstreamRoute route = NetGuardUpstreamRoute.capture(
                connectivity.getLinkProperties(network), peer.getAddress());
        long remaining = deadline - SystemClock.elapsedRealtime();
        if (route == null || remaining <= 0) return;
        BooleanSupplier live = () -> SystemClock.elapsedRealtime() < deadline && authorized.getAsBoolean();

        ProtectedTcpConnector.connectOnNetwork(upstream, new InetSocketAddress(0), peer,
                (int) Math.min(remaining, 3000), live, protect, connectivity, network, route);
        relay(control, upstream, peer, deadline, () -> live.getAsBoolean() && route.isCurrent(connectivity, network));
    }

    /** Both sockets belong to the caller and must close on return. */
    public static void relay(Socket control, Socket upstream, InetSocketAddress expectedUpstream,
            long deadline, BooleanSupplier authorized) throws IOException {
        BooleanSupplier live = () -> SystemClock.elapsedRealtime() < deadline && authorized.getAsBoolean();
        if (!live.getAsBoolean()
                || !(control.getRemoteSocketAddress() instanceof InetSocketAddress proxy)
                || !(upstream.getLocalSocketAddress() instanceof InetSocketAddress bound)) return;
        byte[] address = bound.getAddress().getAddress();
        byte[] connected = ByteBuffer.allocate(address.length + 6)
                .put(new byte[]{5, 0, 0, (byte) (address.length == 16 ? 4 : 1)})
                .put(address).putShort((short) bound.getPort()).array();
        if (!ProtectedTcpConnector.write(control, proxy, connected, 0, connected.length, live)) return;

        byte[] request = new byte[REQUEST.length];
        byte[] reply = new byte[REPLY.length];
        try {
            if (!ProtectedTcpConnector.readExact(control, request, deadline, live)
                    || !Arrays.equals(REQUEST, request)
                    || !ProtectedTcpConnector.write(upstream, expectedUpstream, request, 0, request.length, live)
                    || !ProtectedTcpConnector.readExact(upstream, reply, deadline, live)
                    || !Arrays.equals(REPLY, reply)
                    || !ProtectedTcpConnector.write(control, proxy, reply, 0, reply.length, live)) return;

            // Keep the test stream open until the client closes or authorization ends.
            ProtectedTcpConnector.read(control, request, 0, 1, deadline, live);
        } finally {
            Arrays.fill(request, (byte) 0);
            Arrays.fill(reply, (byte) 0);
        }
    }
}
