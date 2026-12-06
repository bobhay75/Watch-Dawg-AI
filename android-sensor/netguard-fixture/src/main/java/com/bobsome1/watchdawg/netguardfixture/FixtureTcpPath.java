package com.bobsome1.watchdawg.netguardfixture;

import android.net.ConnectivityManager;
import android.net.Network;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.os.SystemClock;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructPollfd;
import android.util.Log;

import hev.htproxy.TProxyService;

import com.bobsome1.watchdawg.netguard.AndroidUpstreamRoute;
import com.bobsome1.watchdawg.netguard.NetGuardUpstreamRoute;
import com.bobsome1.watchdawg.netguard.ProtectedTcpConnector;

import java.io.DataInputStream;
import java.io.File;
import java.io.FileDescriptor;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.function.BooleanSupplier;

/** One approved TCP tuple, one fixed exchange, and no relay to external destinations. */
final class FixtureTcpPath {
    static final int PORT = 5310;
    static final int HOST_OBSERVER_PORT = 51884;
    static final byte[] REQUEST = "NETGUARD-TCP".getBytes(StandardCharsets.US_ASCII);
    static final byte[] REPLY = "NETGUARD-TCP-RETURN".getBytes(StandardCharsets.US_ASCII);
    private static final int FIXTURE_READ_LIMIT_MILLIS = 5000;
    private static final int AUTHORIZATION_CHECK_MILLIS = 250;
    private static final String PROXY_USER = "netguard";
    private static final String TAG = "FixtureTcpPath";
    private final VpnService service;
    private final int observerPort;
    private final boolean ipv6;
    private volatile int localPort;
    private volatile boolean closed;
    private Socket incoming;
    private Socket protectedSocket;

    FixtureTcpPath(VpnService service, int observerPort, boolean ipv6) {
        this.service = service;
        this.observerPort = observerPort;
        this.ipv6 = ipv6;
    }

    void run(ParcelFileDescriptor tun) throws Exception {
        File config = File.createTempFile("netguard-tcp-", ".yml", service.getCacheDir());
        FileDescriptor nativeEnd = new FileDescriptor();
        FileDescriptor pumpEnd = new FileDescriptor();
        byte[] entropy = new byte[24];
        new SecureRandom().nextBytes(entropy);
        byte[] proxyPassword = Base64.getUrlEncoder().withoutPadding().encode(entropy);
        Arrays.fill(entropy, (byte) 0);
        try (ServerSocket proxy = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            Os.socketpair(OsConstants.AF_UNIX, OsConstants.SOCK_DGRAM, 0, nativeEnd, pumpEnd);
            Thread relay = new Thread(() -> relay(proxy, proxyPassword), "netguard-fixed-tcp-proxy");
            Files.write(config.toPath(), ("tunnel:\n  mtu: 1500\n  ipv4: 198.18.0.1\n  ipv6: 'fd00::1'\n"
                    + "socks5:\n  address: 127.0.0.1\n  port: " + proxy.getLocalPort()
                    + "\n  username: '" + PROXY_USER + "'\n  password: '"
                    + new String(proxyPassword, StandardCharsets.US_ASCII) + "'"
                    + "\nmisc:\n  log-level: error\n  connect-timeout: 3000\n").getBytes(StandardCharsets.US_ASCII));
            try (ParcelFileDescriptor nativeFd = ParcelFileDescriptor.dup(nativeEnd)) {
                if (!TProxyService.TProxyStartService(config.getAbsolutePath(), nativeFd.getFd())) {
                    throw new IOException("Native TCP fixture could not start");
                }
                relay.start();
                try {
                    pump(tun.getFileDescriptor(), pumpEnd);
                } finally {
                    closeRelay();
                    try {
                        proxy.close();
                    } finally {
                        TProxyService.TProxyStopService();
                        relay.join(1000);
                    }
                }
            }
        } finally {
            Arrays.fill(proxyPassword, (byte) 0);
            if (pumpEnd.valid()) Os.close(pumpEnd);
            if (nativeEnd.valid()) Os.close(nativeEnd);
            Files.deleteIfExists(config.toPath());
        }
    }

    private void pump(FileDescriptor tun, FileDescriptor nativeSocket) throws Exception {
        StructPollfd fromClient = poll(tun);
        StructPollfd fromNative = poll(nativeSocket);
        StructPollfd[] descriptors = {fromClient, fromNative};
        byte[] packet = new byte[1501];
        ConnectivityManager manager = service.getSystemService(ConnectivityManager.class);
        InetAddress client = InetAddress.getByName(ipv6 ? "fd00::1" : "198.18.0.1");
        InetAddress target = InetAddress.getByName(targetHost());
        int headerLength = ipv6 ? 40 : 20;
        while (tun.valid() && !Thread.currentThread().isInterrupted()) {
            if (Os.poll(descriptors, 200) == 0) continue;
            if ((fromClient.revents & OsConstants.POLLIN) != 0) {
                int size = Os.read(tun, packet, 0, packet.length);
                if (size <= 0) return;
                try {
                    if (!closed && matches(packet, size, client, target)) {
                        int source = word(packet, headerLength);
                        if (word(packet, headerLength + 2) == PORT && source != 0
                                && (localPort == 0 || localPort == source)
                                && ownsTuple(manager, new InetSocketAddress(client, source),
                                    new InetSocketAddress(target, PORT))) {
                            localPort = source;
                            writeFrame(nativeSocket, packet, size);
                        }
                    }
                } finally {
                    Arrays.fill(packet, 0, size, (byte) 0);
                }
            }
            if ((fromNative.revents & OsConstants.POLLIN) != 0) {
                int size = Os.read(nativeSocket, packet, 0, packet.length);
                if (size <= 0) return;
                try {
                    if (localPort != 0 && matches(packet, size, target, client)
                            && word(packet, headerLength) == PORT && word(packet, headerLength + 2) == localPort
                            && isStillAuthorized(manager, new InetSocketAddress(client, localPort),
                                new InetSocketAddress(target, PORT))) {
                        writeFrame(tun, packet, size);
                    }
                } finally {
                    Arrays.fill(packet, 0, size, (byte) 0);
                }
            }
            int error = OsConstants.POLLHUP | OsConstants.POLLNVAL | OsConstants.POLLERR;
            if (((fromClient.revents | fromNative.revents) & error) != 0) return;
        }
    }

    private static void writeFrame(FileDescriptor destination, byte[] packet, int size) throws Exception {
        if (Os.write(destination, packet, 0, size) != size) throw new IOException("Incomplete TCP fixture frame");
    }

    private void relay(ServerSocket proxy, byte[] proxyPassword) {
        try (Socket control = proxy.accept(); Socket upstream = new Socket()) {
            synchronized (this) {
                if (closed) return;
                incoming = control;
                protectedSocket = upstream;
            }
            control.setSoTimeout(5000);
            DataInputStream request = new DataInputStream(control.getInputStream());
            if (localPort == 0 || request.readUnsignedByte() != 5) return;
            byte[] methods = new byte[request.readUnsignedByte()];
            request.readFully(methods);
            boolean passwordOffered = false;
            for (byte method : methods) if (method == 2) passwordOffered = true;
            if (!passwordOffered) return;
            control.getOutputStream().write(new byte[] {5, 2});
            if (!authenticateProxy(request, proxyPassword)) return;
            control.getOutputStream().write(new byte[] {1, 0});
            if (request.readInt() != (ipv6 ? 0x05010004 : 0x05010001)) return;
            byte[] destination = new byte[ipv6 ? 16 : 4];
            request.readFully(destination);
            InetAddress target = InetAddress.getByAddress(destination);
            if (!InetAddress.getByName(targetHost()).equals(target) || request.readUnsignedShort() != PORT) return;
            ConnectivityManager connectivity = service.getSystemService(ConnectivityManager.class);
            InetAddress client = InetAddress.getByName(ipv6 ? "fd00::1" : "198.18.0.1");
            InetSocketAddress admittedClient = new InetSocketAddress(client, localPort);
            InetSocketAddress admittedPeer = new InetSocketAddress(target, PORT);
            BooleanSupplier ownerAuthorized = () -> isStillAuthorized(connectivity, admittedClient, admittedPeer);
            BooleanSupplier authorized;
            InetAddress loopback = InetAddress.getByName(ipv6 ? "::1" : "127.0.0.1");
            InetSocketAddress observer;
            if (ipv6) {
                authorized = ownerAuthorized;
                observer = new InetSocketAddress(loopback, observerPort);
                ProtectedTcpConnector.connect(upstream, new InetSocketAddress(loopback, 0),
                        observer, 3000, authorized, service::protect);
            } else {
                InetAddress host = InetAddress.getByAddress(new byte[] {10, 0, 2, 2});
                Network network = findHostUpstream(connectivity, host);
                if (network == null || observerPort != HOST_OBSERVER_PORT) return;
                NetGuardUpstreamRoute route = NetGuardUpstreamRoute.capture(
                        connectivity.getLinkProperties(network), host);
                if (route == null) return;
                authorized = () -> ownerAuthorized.getAsBoolean() && isHostUpstream(connectivity, network)
                        && route.equals(NetGuardUpstreamRoute.capture(connectivity.getLinkProperties(network), host));
                observer = new InetSocketAddress(host, HOST_OBSERVER_PORT);
                ProtectedTcpConnector.connect(upstream, new InetSocketAddress(0),
                        observer, 3000, authorized, service::protect, socket -> {
                            try {
                                network.bindSocket(socket);
                                return true;
                            } catch (IOException failure) {
                                return false;
                            }
                        });
            }
            control.getOutputStream().write(new byte[] {5, 0, 0, (byte) (ipv6 ? 4 : 1)});
            control.getOutputStream().write(loopback.getAddress());
            control.getOutputStream().write(new byte[] {0, 0});
            byte[] payload = new byte[REQUEST.length];
            if (!readWhileAuthorized(control, request, payload, authorized)
                    || !Arrays.equals(REQUEST, payload)
                    || !ProtectedTcpConnector.write(upstream, observer, payload, 0, payload.length, authorized)) return;
            byte[] reply = new byte[REPLY.length];
            if (!readWhileAuthorized(upstream, upstream.getInputStream(), reply, authorized)
                    || !Arrays.equals(REPLY, reply) || !authorized.getAsBoolean()) return;
            control.getOutputStream().write(REPLY);
            waitForClientOrRevocation(control, request, authorized);
        } catch (IOException error) {
            synchronized (this) {
                if (!closed) Log.w(TAG, "Fixture TCP exchange ended", error);
            }
        }
    }

    private static boolean authenticateProxy(DataInputStream request, byte[] password) throws IOException {
        if (request.readUnsignedByte() != 1) return false;
        byte[] username = new byte[request.readUnsignedByte()];
        request.readFully(username);
        if (!Arrays.equals(username, PROXY_USER.getBytes(StandardCharsets.US_ASCII))) return false;
        byte[] supplied = new byte[request.readUnsignedByte()];
        try {
            request.readFully(supplied);
            return MessageDigest.isEqual(password, supplied);
        } finally {
            Arrays.fill(supplied, (byte) 0);
        }
    }

    static boolean readWhileAuthorized(Socket socket, InputStream input, byte[] message,
            BooleanSupplier authorized) throws IOException {
        long deadline = SystemClock.elapsedRealtime() + FIXTURE_READ_LIMIT_MILLIS;
        int offset = 0;
        while (offset < message.length && authorized.getAsBoolean()) {
            long remaining = deadline - SystemClock.elapsedRealtime();
            if (remaining <= 0) return false;
            socket.setSoTimeout((int) Math.min(remaining, AUTHORIZATION_CHECK_MILLIS));
            try {
                int count = input.read(message, offset, message.length - offset);
                if (count < 0) return false;
                offset += count;
            } catch (SocketTimeoutException idle) {
                // Poll authorization without discarding previously read bytes.
            }
        }
        return offset == message.length && authorized.getAsBoolean();
    }

    private static void waitForClientOrRevocation(Socket control, DataInputStream request,
            BooleanSupplier authorized) throws IOException {
        long deadline = SystemClock.elapsedRealtime() + FIXTURE_READ_LIMIT_MILLIS;
        while (authorized.getAsBoolean()) {
            long remaining = deadline - SystemClock.elapsedRealtime();
            if (remaining <= 0) return;
            control.setSoTimeout((int) Math.min(remaining, AUTHORIZATION_CHECK_MILLIS));
            try {
                request.read();
                return;
            } catch (SocketTimeoutException idle) {
                // Recheck the owner and bound route even when the client sends nothing.
            }
        }
    }

    @SuppressWarnings("deprecation")
    private static Network findHostUpstream(ConnectivityManager connectivity, InetAddress host) {
        for (Network network : connectivity.getAllNetworks()) {
            if (isHostUpstream(connectivity, network)
                    && AndroidUpstreamRoute.hasUsableRoute(connectivity.getLinkProperties(network), host)) {
                return network;
            }
        }
        return null;
    }

    private static boolean isHostUpstream(ConnectivityManager connectivity, Network network) {
        return AndroidUpstreamRoute.isUsableNetwork(connectivity.getNetworkCapabilities(network));
    }

    private boolean isStillAuthorized(ConnectivityManager connectivity, InetSocketAddress client,
            InetSocketAddress peer) {
        return !closed && client.getPort() == localPort && ownsTuple(connectivity, client, peer);
    }

    private static boolean ownsTuple(ConnectivityManager connectivity, InetSocketAddress client,
            InetSocketAddress peer) {
        try {
            return connectivity.getConnectionOwnerUid(OsConstants.IPPROTO_TCP, client, peer) == Process.myUid();
        } catch (SecurityException denied) {
            return false;
        }
    }

    synchronized void closeRelay() {
        closed = true;
        closeSocket(incoming);
        closeSocket(protectedSocket);
    }

    private static void closeSocket(Socket socket) {
        try {
            if (socket != null) socket.close();
        } catch (IOException error) {
            Log.w(TAG, "Could not close fixture TCP socket", error);
        }
    }

    private static StructPollfd poll(FileDescriptor descriptor) {
        StructPollfd poll = new StructPollfd();
        poll.fd = descriptor;
        poll.events = (short) OsConstants.POLLIN;
        return poll;
    }

    private String targetHost() {
        return ipv6 ? FixtureVpnService.IPV6_DESTINATION : FixtureVpnService.IPV4_DESTINATION;
    }

    private boolean matches(byte[] packet, int size, InetAddress src, InetAddress dst) {
        int headerLength = ipv6 ? 40 : 20;
        if (size < headerLength + 20 || size > 1500) return false;
        if (ipv6) {
            if ((packet[0] & 0xf0) != 0x60 || word(packet, 4) != size - headerLength || packet[6] != 6) return false;
        } else {
            if (packet[0] != 0x45 || word(packet, 2) != size || packet[9] != 6
                    || (word(packet, 6) & 0xbfff) != 0) return false;
        }
        int addressStart = ipv6 ? 8 : 12;
        int addressMiddle = ipv6 ? 24 : 16;
        int tcpLength = (packet[headerLength + 12] & 0xf0) >>> 2;
        return tcpLength >= 20 && tcpLength <= size - headerLength
                && Arrays.equals(src.getAddress(), Arrays.copyOfRange(packet, addressStart, addressMiddle))
                && Arrays.equals(dst.getAddress(), Arrays.copyOfRange(packet, addressMiddle, headerLength));
    }

    private static int word(byte[] packet, int offset) {
        return ((packet[offset] & 0xff) << 8) | (packet[offset + 1] & 0xff);
    }
}
