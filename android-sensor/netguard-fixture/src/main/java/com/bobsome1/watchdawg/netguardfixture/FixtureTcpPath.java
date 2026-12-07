package com.bobsome1.watchdawg.netguardfixture;

import android.net.ConnectivityManager;
import android.net.Network;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.os.SystemClock;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructPollfd;
import android.util.Log;

import com.bobsome1.watchdawg.netguard.AndroidUpstreamRoute;
import com.bobsome1.watchdawg.netguard.AuthenticatedSocksPeer;
import com.bobsome1.watchdawg.netguard.NativeNetGuardTunnel;
import com.bobsome1.watchdawg.netguard.NetGuardUpstreamRoute;
import com.bobsome1.watchdawg.netguard.ProtectedTcpConnector;
import com.bobsome1.watchdawg.netguard.TcpOpeningClaim;

import java.io.FileDescriptor;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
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
    private static final String TAG = "FixtureTcpPath";
    private final VpnService service;
    private final int observerPort;
    private final boolean ipv6;
    private final TcpOpeningClaim flowClaim = new TcpOpeningClaim();
    private volatile boolean closed;
    private Socket incoming;
    private Socket protectedSocket;

    FixtureTcpPath(VpnService service, int observerPort, boolean ipv6) {
        this.service = service;
        this.observerPort = observerPort;
        this.ipv6 = ipv6;
    }

    void run(ParcelFileDescriptor tun) throws Exception {
        FileDescriptor nativeEnd = new FileDescriptor();
        FileDescriptor pumpEnd = new FileDescriptor();
        byte[] entropy = new byte[24];
        new SecureRandom().nextBytes(entropy);
        byte[] proxyPassword = Base64.getUrlEncoder().withoutPadding().encode(entropy);
        Arrays.fill(entropy, (byte) 0);
        try (ServerSocket proxy = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            Os.socketpair(OsConstants.AF_UNIX, OsConstants.SOCK_DGRAM | OsConstants.SOCK_NONBLOCK,
                    0, nativeEnd, pumpEnd);
            Thread relay = new Thread(() -> relay(proxy, proxyPassword), "netguard-fixed-tcp-proxy");
            try (NativeNetGuardTunnel worker = NativeNetGuardTunnel.start(
                    service.getCacheDir(), nativeEnd, proxy.getLocalPort(), proxyPassword)) {
                relay.start();
                try {
                    pump(tun.getFileDescriptor(), pumpEnd, worker);
                } finally {
                    closeRelay();
                    try {
                        proxy.close();
                    } finally {
                        relay.join(1000);
                    }
                }
            }
        } finally {
            Arrays.fill(proxyPassword, (byte) 0);
            if (pumpEnd.valid()) Os.close(pumpEnd);
            if (nativeEnd.valid()) Os.close(nativeEnd);
        }
    }

    private void pump(FileDescriptor tun, FileDescriptor nativeSocket, NativeNetGuardTunnel worker) throws Exception {
        StructPollfd fromClient = poll(tun);
        StructPollfd fromNative = poll(nativeSocket);
        StructPollfd[] descriptors = {fromClient, fromNative};
        byte[] packet = new byte[1501];
        ConnectivityManager manager = service.getSystemService(ConnectivityManager.class);
        InetAddress client = InetAddress.getByName(ipv6 ? "fd00::1" : "198.18.0.1");
        InetAddress target = InetAddress.getByName(targetHost());
        int headerLength = ipv6 ? 40 : 20;
        while (tun.valid() && !Thread.currentThread().isInterrupted()) {
            int events = Os.poll(descriptors, 200);
            if (!worker.isRunning()) {
                throw new IOException("Native TCP fixture stopped while its VPN was active");
            }
            if (events == 0) continue;
            if ((fromClient.revents & OsConstants.POLLIN) != 0) {
                int size = Os.read(tun, packet, 0, packet.length);
                if (size <= 0) return;
                try {
                    if (!closed && matches(packet, size, client, target)) {
                        int source = word(packet, headerLength);
                        boolean opening = (packet[headerLength + 13] & 0x3f) == 0x02;
                        int sequence = (word(packet, headerLength + 4) << 16) | word(packet, headerLength + 6);
                        InetSocketAddress sourceEndpoint = new InetSocketAddress(client, source);
                        InetSocketAddress targetEndpoint = new InetSocketAddress(target, PORT);
                        if (word(packet, headerLength + 2) == PORT && source != 0
                                && ownsTuple(manager, sourceEndpoint, targetEndpoint)
                                && flowClaim.acceptsPacket(sourceEndpoint, targetEndpoint, opening, sequence)) {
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
                    TcpOpeningClaim.Opening opening = flowClaim.current();
                    if (opening != null && matches(packet, size, target, client)
                            && word(packet, headerLength) == opening.peer.getPort()
                            && word(packet, headerLength + 2) == opening.client.getPort()
                            && isStillAuthorized(manager, opening)) {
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
        try {
            if (Os.write(destination, packet, 0, size) != size) throw new IOException("Incomplete TCP fixture frame");
        } catch (ErrnoException error) {
            // Full datagram queues may drop a frame. TCP can retry while its flow remains authorized.
            if (error.errno != OsConstants.EAGAIN) throw error;
        }
    }

    private Socket acceptAuthorizedProxy(ServerSocket proxy, byte[] proxyPassword) throws IOException {
        while (!closed) {
            Socket candidate = proxy.accept();
            boolean admitted = false;
            try {
                synchronized (this) {
                    if (closed) return null;
                    incoming = candidate;
                }
                if (flowClaim.current() == null) continue;
                InetSocketAddress peer;
                try {
                    peer = AuthenticatedSocksPeer.readConnect(candidate, proxyPassword, 1500);
                } catch (IOException rejected) {
                    // An incomplete local handshake does not consume the approved flow.
                    continue;
                }
                admitted = !closed && flowClaim.claim(peer) != null;
                if (admitted) return candidate;
            } finally {
                if (!admitted) closeSocket(candidate);
            }
        }
        return null;
    }

    private void relay(ServerSocket proxy, byte[] proxyPassword) {
        try (Socket control = acceptAuthorizedProxy(proxy, proxyPassword)) {
            if (control != null) relayApprovedConnection(control, flowClaim.current());
        } catch (IOException error) {
            synchronized (this) {
                if (!closed) Log.w(TAG, "Fixture TCP exchange ended", error);
            }
        }
    }

    private void relayApprovedConnection(Socket control, TcpOpeningClaim.Opening opening) throws IOException {
        try (Socket upstream = new Socket()) {
            synchronized (this) {
                if (closed) return;
                protectedSocket = upstream;
            }
            ConnectivityManager connectivity = service.getSystemService(ConnectivityManager.class);
            BooleanSupplier ownerAuthorized = () -> isStillAuthorized(connectivity, opening);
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
                authorized = () -> ownerAuthorized.getAsBoolean() && route.isCurrent(connectivity, network);
                observer = new InetSocketAddress(host, HOST_OBSERVER_PORT);
                ProtectedTcpConnector.connectOnNetwork(upstream, new InetSocketAddress(0), observer, 3000,
                        ownerAuthorized, service::protect, connectivity, network, route);
            }
            if (!authorized.getAsBoolean()) return;
            control.getOutputStream().write(new byte[] {5, 0, 0, (byte) (ipv6 ? 4 : 1)});
            control.getOutputStream().write(loopback.getAddress());
            control.getOutputStream().write(new byte[] {0, 0});
            byte[] payload = new byte[REQUEST.length];
            if (!readWhileAuthorized(control, payload, authorized)
                    || !Arrays.equals(REQUEST, payload)
                    || !ProtectedTcpConnector.write(upstream, observer, payload, 0, payload.length, authorized)) return;
            byte[] reply = new byte[REPLY.length];
            if (!readWhileAuthorized(upstream, reply, authorized)
                    || !Arrays.equals(REPLY, reply) || !authorized.getAsBoolean()) return;
            control.getOutputStream().write(REPLY);
            ProtectedTcpConnector.read(control, new byte[1], 0, 1,
                    SystemClock.elapsedRealtime() + FIXTURE_READ_LIMIT_MILLIS, authorized);
        }
    }

    static boolean readWhileAuthorized(Socket socket, byte[] message,
            BooleanSupplier authorized) throws IOException {
        long deadline = SystemClock.elapsedRealtime() + FIXTURE_READ_LIMIT_MILLIS;
        int offset = 0;
        while (offset < message.length) {
            int count = ProtectedTcpConnector.read(socket, message, offset, message.length - offset, deadline, authorized);
            if (count <= 0) return false;
            offset += count;
        }
        return authorized.getAsBoolean();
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

    private boolean isStillAuthorized(ConnectivityManager connectivity, TcpOpeningClaim.Opening opening) {
        return !closed && ownsTuple(connectivity, opening.client, opening.peer);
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
