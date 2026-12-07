package com.bobsome1.watchdawg.netguard;

import android.net.ConnectivityManager;
import android.net.Network;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.function.BooleanSupplier;
import java.util.function.Predicate;

/** Connects a caller-owned stream to an already authorized numeric peer. */
public final class ProtectedTcpConnector {
    private ProtectedTcpConnector() {}

    public static void connect(Socket socket, InetSocketAddress local, InetSocketAddress peer,
            int timeoutMillis, BooleanSupplier authorized, Predicate<Socket> protect) throws IOException {
        connect(socket, local, peer, timeoutMillis, authorized, protect, ignored -> true);
    }

    public static void connect(Socket socket, InetSocketAddress local, InetSocketAddress peer,
            int timeoutMillis, BooleanSupplier authorized, Predicate<Socket> protect,
            Predicate<Socket> bindUpstream) throws IOException {
        if (socket.isClosed() || socket.isBound() || socket.isConnected()
                || local.isUnresolved() || peer.isUnresolved() || peer.getPort() == 0
                || peer.getAddress().isAnyLocalAddress() || peer.getAddress().isMulticastAddress()
                || timeoutMillis <= 0) {
            throw new IOException("Invalid protected TCP socket or endpoint");
        }

        try {
            if (!authorized.getAsBoolean()) throw new IOException("TCP authorization is unavailable");
            // A local bind creates the descriptor Android needs without contacting the peer.
            socket.bind(local);
            if (!protect.test(socket) || socket.isClosed() || socket.isConnected()) {
                throw new IOException("Could not protect the TCP socket before connect");
            }
            if (!authorized.getAsBoolean()) throw new IOException("TCP authorization ended before upstream binding");
            if (!bindUpstream.test(socket) || socket.isClosed() || !socket.isBound() || socket.isConnected()) {
                throw new IOException("Could not bind the protected TCP socket before connect");
            }
            if (!authorized.getAsBoolean()) throw new IOException("TCP authorization ended before connect");
            socket.connect(peer, timeoutMillis);
            if (!authorized.getAsBoolean()) throw new IOException("TCP authorization ended during connect");
            if (socket.isClosed() || !socket.isConnected() || !peer.equals(socket.getRemoteSocketAddress())) {
                throw new IOException("TCP socket did not connect to the authorized numeric peer");
            }
        } catch (IOException | RuntimeException failure) {
            try {
                socket.close();
            } catch (IOException closing) {
                failure.addSuppressed(closing);
            }
            throw failure;
        }
    }

    /** Connects through the same Android network and peer route checked during admission. */
    public static void connectOnNetwork(Socket socket, InetSocketAddress local, InetSocketAddress peer,
            int timeoutMillis, BooleanSupplier authorized, Predicate<Socket> protect,
            ConnectivityManager connectivity, Network upstream, NetGuardUpstreamRoute route) throws IOException {
        connect(socket, local, peer, timeoutMillis,
                () -> route.getPeer().equals(peer.getAddress()) && authorized.getAsBoolean()
                        && route.isCurrent(connectivity, upstream),
                protect, candidate -> {
                    try {
                        upstream.bindSocket(candidate);
                        return true;
                    } catch (IOException failure) {
                        return false;
                    }
                });
    }

    /** The caller serializes writes with revocation for this exact peer. */
    public static boolean write(Socket socket, InetSocketAddress peer, byte[] bytes, int offset,
            int length, BooleanSupplier authorized) throws IOException {
        if (offset < 0 || length < 0 || offset > bytes.length - length || socket.isClosed()
                || !socket.isConnected() || !peer.equals(socket.getRemoteSocketAddress())
                || !authorized.getAsBoolean()) return false;
        socket.getOutputStream().write(bytes, offset, length);
        return true;
    }
}
