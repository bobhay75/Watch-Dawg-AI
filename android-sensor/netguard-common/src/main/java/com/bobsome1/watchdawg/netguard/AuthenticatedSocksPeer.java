package com.bobsome1.watchdawg.netguard;

import java.io.DataInputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.function.Predicate;

/** Reads an authenticated numeric CONNECT target. The caller must authorize the exact flow. */
public final class AuthenticatedSocksPeer {
    public static final String USERNAME = "netguard";
    private static final byte[] USERNAME_BYTES = USERNAME.getBytes(StandardCharsets.US_ASCII);

    private AuthenticatedSocksPeer() {}

    /** The caller owns the accepted socket and closes the listener to interrupt an idle accept. */
    public static Socket acceptConnect(ServerSocket listener, byte[] password, int timeoutMillis,
            BooleanSupplier active, Predicate<Socket> register, Predicate<InetSocketAddress> claim)
            throws IOException {
        while (active.getAsBoolean()) {
            Socket candidate = listener.accept();
            boolean admitted = false;
            try {
                if (!register.test(candidate)) continue;
                InetSocketAddress peer;
                try {
                    peer = readConnect(candidate, password, timeoutMillis);
                } catch (IOException rejected) {
                    // Incomplete handshakes cannot consume the authorized opening.
                    continue;
                }
                admitted = peer != null && active.getAsBoolean() && claim.test(peer);
                if (admitted) return candidate;
            } finally {
                if (!admitted) candidate.close();
            }
        }
        return null;
    }

    public static InetSocketAddress readConnect(Socket control, byte[] password, int timeoutMillis)
            throws IOException {
        if (timeoutMillis <= 0) throw new IllegalArgumentException("Positive SOCKS timeout required");
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis);
        DataInputStream request = new DataInputStream(new FilterInputStream(control.getInputStream()) {
            @Override
            public int read() throws IOException {
                setRemainingTimeout();
                return in.read();
            }

            @Override
            public int read(byte[] bytes, int offset, int length) throws IOException {
                setRemainingTimeout();
                return in.read(bytes, offset, length);
            }

            private void setRemainingTimeout() throws IOException {
                long remaining = deadline - System.nanoTime();
                if (remaining <= 0) throw new SocketTimeoutException("SOCKS handshake deadline reached");
                control.setSoTimeout((int) Math.max(1, TimeUnit.NANOSECONDS.toMillis(remaining)));
            }
        });
        InetSocketAddress destination = readConnect(request, control.getOutputStream(), password);
        if (deadline - System.nanoTime() <= 0) throw new SocketTimeoutException("SOCKS handshake deadline reached");
        return destination;
    }

    public static InetSocketAddress readConnect(DataInputStream request, OutputStream response, byte[] password)
            throws IOException {
        if (request.readUnsignedByte() != 5) return null;
        byte[] methods = new byte[request.readUnsignedByte()];
        request.readFully(methods);
        boolean passwordOffered = false;
        for (byte method : methods) if (method == 2) passwordOffered = true;
        if (!passwordOffered) return null;
        response.write(new byte[] {5, 2});
        if (!authenticate(request, password)) return null;
        response.write(new byte[] {1, 0});

        if (request.readUnsignedByte() != 5 || request.readUnsignedByte() != 1
                || request.readUnsignedByte() != 0) return null;
        int addressType = request.readUnsignedByte();
        if (addressType != 1 && addressType != 4) return null;
        byte[] bytes = new byte[addressType == 1 ? 4 : 16];
        request.readFully(bytes);
        InetAddress target = InetAddress.getByAddress(bytes);
        if (target.getAddress().length != bytes.length || target.isAnyLocalAddress()
                || target.isMulticastAddress()) return null;
        int port = request.readUnsignedShort();
        return port == 0 ? null : new InetSocketAddress(target, port);
    }

    private static boolean authenticate(DataInputStream request, byte[] password) throws IOException {
        if (request.readUnsignedByte() != 1) return false;
        byte[] username = new byte[request.readUnsignedByte()];
        request.readFully(username);
        if (!Arrays.equals(username, USERNAME_BYTES)) return false;
        byte[] supplied = new byte[request.readUnsignedByte()];
        try {
            request.readFully(supplied);
            return MessageDigest.isEqual(password, supplied);
        } finally {
            Arrays.fill(supplied, (byte) 0);
        }
    }
}
