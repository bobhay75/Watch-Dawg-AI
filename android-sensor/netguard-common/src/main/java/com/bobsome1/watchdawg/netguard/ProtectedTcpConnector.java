package com.bobsome1.watchdawg.netguard;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.function.Predicate;

/** Connects a caller-owned stream to an already authorized numeric peer. */
public final class ProtectedTcpConnector {
    private ProtectedTcpConnector() {}

    public static void connect(Socket socket, InetSocketAddress local, InetSocketAddress peer,
            int timeoutMillis, Predicate<Socket> protect) throws IOException {
        if (socket.isClosed() || socket.isBound() || socket.isConnected()
                || local.isUnresolved() || peer.isUnresolved() || peer.getPort() == 0
                || peer.getAddress().isAnyLocalAddress() || peer.getAddress().isMulticastAddress()
                || timeoutMillis <= 0) {
            throw new IOException("Invalid protected TCP socket or endpoint");
        }

        // A local bind creates the descriptor Android needs without contacting the peer.
        socket.bind(local);
        if (!protect.test(socket) || socket.isClosed() || socket.isConnected()) {
            throw new IOException("Could not protect the TCP socket before connect");
        }
        socket.connect(peer, timeoutMillis);
        if (socket.isClosed() || !socket.isConnected() || !peer.equals(socket.getRemoteSocketAddress())) {
            throw new IOException("TCP socket did not connect to the authorized numeric peer");
        }
    }
}
