package com.bobsome1.watchdawg.netguard;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;

/** Reads an authenticated numeric CONNECT target. The caller must authorize the exact flow. */
public final class AuthenticatedSocksPeer {
    public static final String USERNAME = "netguard";
    private static final byte[] USERNAME_BYTES = USERNAME.getBytes(StandardCharsets.US_ASCII);

    private AuthenticatedSocksPeer() {}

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
