package com.bobsome1.watchdawg.netguardfixture;

import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructPollfd;
import android.test.InstrumentationTestCase;

import com.bobsome1.watchdawg.netguard.AuthenticatedSocksPeer;
import com.bobsome1.watchdawg.netguard.ProtectedTcpConnector;

import hev.htproxy.TProxyService;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.File;
import java.io.FileDescriptor;
import java.net.ConnectException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

@SuppressWarnings("deprecation")
public final class NetGuardTunnelDeviceTest extends InstrumentationTestCase {
    private static final int TIMEOUT_MS = 5000;
    private static final byte[] PAYLOAD = "watchdawg-vpn-fixture".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] IPV4_PACKET = hex(
            "450000310001000040118a6dc6120001c6336407753114b4001dcac3"
                    + "7761746368646177672d76706e2d66697874757265");
    private static final byte[] IPV6_PACKET = hex(
            "60000000001d1140fd00000000000000000000000000000120010db8000000000000000000000007"
                    + "753214b4001d904f7761746368646177672d76706e2d66697874757265");
    private static final byte[] DNS_QUERY_PACKET = hex(
            "4500003d0003000040118a5fc6120001c6336407753300350029b033"
                    + "4e4701000001000000000000076669787475726507696e76616c69640000010001");
    private static final byte[] DNS_NXDOMAIN = hex(
            "4e4781830001000000000000076669787475726507696e76616c69640000010001");
    private static final int TCP_PORT = 5301;
    private static final byte[] TCP_REQUEST = "fixture-tcp-request".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] TCP_REPLY = "fixture-tcp-response".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] NO_PAYLOAD = new byte[0];

    @FunctionalInterface
    private interface TunnelCheck {
        void verify(FileDescriptor peer) throws Exception;
    }

    public void testDualStackTrafficInAndroidProcess() throws Exception {
        InetAddress loopback = InetAddress.getByAddress(new byte[] {127, 0, 0, 1});
        ExecutorService fixture = Executors.newSingleThreadExecutor();
        try (ServerSocket server = new ServerSocket(0, 7, loopback)) {
            server.setSoTimeout(TIMEOUT_MS);
            Future<?> socks = fixture.submit(() -> {
                relay(server, loopback, IPV4_PACKET, 12, 16, 20, PAYLOAD);
                relay(server, loopback, IPV6_PACKET, 8, 24, 40, PAYLOAD);
                relay(server, loopback, DNS_QUERY_PACKET, 12, 16, 20, DNS_NXDOMAIN);
                relayTcp(server, IPV4_PACKET, 16, 20, false);
                relayTcp(server, IPV6_PACKET, 24, 40, false);
                relayTcp(server, IPV4_PACKET, 16, 20, true);
                relayTcp(server, IPV6_PACKET, 24, 40, true);
                return null;
            });
            withTunnel(server.getLocalPort(), peer -> {
                roundTrip(peer, IPV4_PACKET, 12, 16, 20, PAYLOAD);
                roundTrip(peer, IPV6_PACKET, 8, 24, 40, PAYLOAD);
                roundTrip(peer, DNS_QUERY_PACKET, 12, 16, 20, DNS_NXDOMAIN);
                roundTripTcp(peer, IPV4_PACKET, 20, 30011, false);
                roundTripTcp(peer, IPV6_PACKET, 40, 30012, false);
                roundTripTcp(peer, IPV4_PACKET, 20, 30013, true);
                roundTripTcp(peer, IPV6_PACKET, 40, 30014, true);
                socks.get(TIMEOUT_MS, TimeUnit.MILLISECONDS);
            });
        } finally {
            fixture.shutdownNow();
        }
    }

    public void testTcpProxyRejectsIncorrectSessionCredential() throws Exception {
        byte[] password = {42, 43};
        byte[] request = {
            5, 1, 2, 1, 8, 'n', 'e', 't', 'g', 'u', 'a', 'r', 'd', 2, 42, 44,
            5, 1, 0, 1, 127, 0, 0, 1, 0x14, (byte) 0xbe
        };
        assertNull(AuthenticatedSocksPeer.readConnect(
                new DataInputStream(new ByteArrayInputStream(request)), new ByteArrayOutputStream(), password));
        request[15] = 43;
        assertEquals(new InetSocketAddress("127.0.0.1", 5310), AuthenticatedSocksPeer.readConnect(
                new DataInputStream(new ByteArrayInputStream(request)), new ByteArrayOutputStream(), password));
        request[19] = 3; // Domain requests cannot cause DNS resolution in the proxy.
        assertNull(AuthenticatedSocksPeer.readConnect(
                new DataInputStream(new ByteArrayInputStream(request)), new ByteArrayOutputStream(), password));
    }

    public void testTcpRevocationRejectsAnIncompleteReply() throws Exception {
        InetAddress loopback = InetAddress.getLoopbackAddress();
        try (ServerSocket listener = new ServerSocket(0, 1, loopback);
                Socket sender = new Socket(loopback, listener.getLocalPort());
                Socket receiver = listener.accept()) {
            sender.getOutputStream().write(42);
            byte[] message = new byte[2];
            AtomicInteger checks = new AtomicInteger();
            assertFalse(ProtectedTcpConnector.readExact(receiver, message, SystemClock.elapsedRealtime() + 5000,
                    () -> checks.getAndIncrement() == 0));
            assertEquals(0, message[0]);
            assertEquals(2, checks.get());
        }
    }

    public void testTcpReadRejectsQueuedBytesAtDeadline() throws Exception {
        InetAddress loopback = InetAddress.getLoopbackAddress();
        try (ServerSocket listener = new ServerSocket(0, 1, loopback);
                Socket sender = new Socket(loopback, listener.getLocalPort());
                Socket receiver = listener.accept()) {
            sender.getOutputStream().write(42);
            byte[] message = new byte[1];
            long deadline = SystemClock.elapsedRealtime();
            assertEquals(-1, ProtectedTcpConnector.read(receiver, message, 0, message.length, deadline, () -> true));
            assertEquals(0, message[0]);
            receiver.setSoTimeout(TIMEOUT_MS);
            assertEquals(42, receiver.getInputStream().read());
        }
    }

    public void testTcpClosesWhenLoopbackProxyIsUnreachable() throws Exception {
        InetAddress loopback = InetAddress.getByAddress(new byte[] {127, 0, 0, 1});
        FileDescriptor reserved = Os.socket(OsConstants.AF_INET, OsConstants.SOCK_STREAM, 0);
        try {
            Os.bind(reserved, loopback, 0);
            InetSocketAddress unreachable = (InetSocketAddress) Os.getsockname(reserved);
            try (Socket probe = new Socket()) {
                probe.connect(unreachable, TIMEOUT_MS);
                fail("The reserved fixture proxy must refuse connections");
            } catch (ConnectException expected) {
                // The port remains bound without a listener, so another process cannot claim it.
            }
            withTunnel(unreachable.getPort(), peer -> {
                roundTripTcp(peer, IPV4_PACKET, 20, 30015, true);
                roundTripTcp(peer, IPV6_PACKET, 40, 30016, true);
            });
        } finally {
            Os.close(reserved);
        }
    }

    private void withTunnel(int socksPort, TunnelCheck check) throws Exception {
        File config = File.createTempFile("netguard-fixture-", ".yml",
                getInstrumentation().getTargetContext().getCacheDir());
        FileDescriptor tunnel = new FileDescriptor();
        FileDescriptor peer = new FileDescriptor();
        try {
            Os.socketpair(OsConstants.AF_UNIX, OsConstants.SOCK_DGRAM, 0, tunnel, peer);
            try (ParcelFileDescriptor fd = ParcelFileDescriptor.dup(tunnel)) {
                Files.write(config.toPath(), ("tunnel:\n  mtu: 1500\n  ipv4: 198.18.0.1\n"
                        + "  ipv6: 'fd00::1'\nsocks5:\n  address: 127.0.0.1\n  port: "
                        + socksPort + "\n  udp: 'udp'\nmisc:\n  log-level: error\n"
                        + "  connect-timeout: 3000\n").getBytes(StandardCharsets.US_ASCII));
                assertTrue(TProxyService.TProxyStartService(config.getAbsolutePath(), fd.getFd()));
                try {
                    check.verify(peer);
                } finally {
                    assertTrue(TProxyService.TProxyStopService());
                    assertFalse(TProxyService.TProxyIsRunning());
                }
            }
        } finally {
            if (peer.valid()) Os.close(peer);
            if (tunnel.valid()) Os.close(tunnel);
            Files.deleteIfExists(config.toPath());
        }
    }

    private static void relay(ServerSocket server, InetAddress loopback, byte[] packet,
            int source, int destination, int transport, byte[] reply) throws Exception {
        try (Socket control = server.accept(); DatagramSocket relay = new DatagramSocket(0, loopback)) {
            control.setSoTimeout(TIMEOUT_MS);
            relay.setSoTimeout(TIMEOUT_MS);
            DataInputStream input = new DataInputStream(control.getInputStream());
            negotiate(control, input);
            assertEquals(5, input.readUnsignedByte());
            assertEquals(3, input.readUnsignedByte());
            assertEquals(0, input.readUnsignedByte());
            int addressType = input.readUnsignedByte();
            assertTrue(addressType == 1 || addressType == 4);
            byte[] addressAndPort = new byte[addressType == 1 ? 6 : 18];
            input.readFully(addressAndPort);
            int port = relay.getLocalPort();
            control.getOutputStream().write(new byte[] {5, 0, 0, 1, 127, 0, 0, 1,
                    (byte) (port >>> 8), (byte) port});

            DatagramPacket datagram = new DatagramPacket(new byte[256], 256);
            relay.receive(datagram);
            byte[] body = Arrays.copyOf(datagram.getData(), datagram.getLength());
            int addressLength = destination - source;
            int payloadOffset = 6 + addressLength;
            byte[] expected = Arrays.copyOfRange(packet, transport + 8, packet.length);
            assertEquals(payloadOffset + expected.length, body.length);
            assertTrue(Arrays.equals(new byte[] {0, 0, 0, (byte) (addressLength == 4 ? 1 : 4)},
                    Arrays.copyOf(body, 4)));
            assertTrue(Arrays.equals(Arrays.copyOfRange(packet, destination, transport),
                    Arrays.copyOfRange(body, 4, 4 + addressLength)));
            assertTrue(Arrays.equals(Arrays.copyOfRange(packet, transport + 2, transport + 4),
                    Arrays.copyOfRange(body, 4 + addressLength, 6 + addressLength)));
            assertTrue(Arrays.equals(expected, Arrays.copyOfRange(body, payloadOffset, body.length)));
            byte[] response = Arrays.copyOf(body, payloadOffset + reply.length);
            System.arraycopy(reply, 0, response, payloadOffset, reply.length);
            relay.send(new DatagramPacket(response, response.length, datagram.getSocketAddress()));
        }
    }

    private static void negotiate(Socket control, DataInputStream input) throws Exception {
        assertEquals(5, input.readUnsignedByte());
        byte[] methods = new byte[input.readUnsignedByte()];
        input.readFully(methods);
        assertTrue("fixture client supports no-auth SOCKS", containsZero(methods));
        control.getOutputStream().write(new byte[] {5, 0});
    }

    private static void relayTcp(ServerSocket server, byte[] template, int destination, int transport,
            boolean refuse) throws Exception {
        try (Socket control = server.accept()) {
            control.setSoTimeout(TIMEOUT_MS);
            DataInputStream input = new DataInputStream(control.getInputStream());
            negotiate(control, input);
            assertEquals(5, input.readUnsignedByte());
            assertEquals(1, input.readUnsignedByte());
            assertEquals(0, input.readUnsignedByte());
            assertEquals(transport == 20 ? 1 : 4, input.readUnsignedByte());
            byte[] address = new byte[transport - destination];
            input.readFully(address);
            assertArrayEquals(Arrays.copyOfRange(template, destination, transport), address);
            assertEquals(TCP_PORT, input.readUnsignedShort());
            if (refuse) {
                control.getOutputStream().write(new byte[] {5, 2, 0, 1, 127, 0, 0, 1, 0, 0});
                try (ParcelFileDescriptor descriptor = ParcelFileDescriptor.fromSocket(control)) {
                    StructPollfd poll = new StructPollfd();
                    poll.fd = descriptor.getFileDescriptor();
                    poll.events = (short) OsConstants.POLLIN;
                    assertEquals("Refused SOCKS connection must close", 1,
                            Os.poll(new StructPollfd[] {poll}, TIMEOUT_MS));
                    try {
                        assertEquals("Refused SOCKS connection must receive no application bytes", 0,
                                Os.read(poll.fd, new byte[1], 0, 1));
                    } catch (ErrnoException error) {
                        if (error.errno != OsConstants.ECONNRESET) throw error;
                    }
                }
                return;
            }
            control.getOutputStream().write(new byte[] {5, 0, 0, 1, 127, 0, 0, 1, 0, 0});
            byte[] request = new byte[TCP_REQUEST.length];
            input.readFully(request);
            assertArrayEquals(TCP_REQUEST, request);
            control.getOutputStream().write(TCP_REPLY);
        }
    }

    private static void roundTripTcp(FileDescriptor peer, byte[] template, int ipSize, int port,
            boolean refused) throws Exception {
        sendTcp(peer, template, ipSize, port, 1000, 0, 0x02, NO_PAYLOAD);
        long deadline = SystemClock.elapsedRealtime() + TIMEOUT_MS;
        ByteBuffer synAck = readTcp(peer, template, ipSize, port, deadline);
        assertEquals(0x12, synAck.get(13) & 0x12);
        assertEquals(1001, synAck.getInt(8));
        int remoteSequence = synAck.getInt(4) + 1;
        sendTcp(peer, template, ipSize, port, 1001, remoteSequence, 0x10, NO_PAYLOAD);
        sendTcp(peer, template, ipSize, port, 1001, remoteSequence, 0x18, TCP_REQUEST);
        ByteBuffer reply = ByteBuffer.allocate(TCP_REPLY.length);
        while (reply.hasRemaining()) {
            ByteBuffer segment = readTcp(peer, template, ipSize, port, deadline);
            segment.position((Byte.toUnsignedInt(segment.get(12)) >>> 4) * 4);
            if (refused) {
                assertFalse("Refused TCP flow must receive no reply body", segment.hasRemaining());
                if ((segment.get(13) & 0x01) != 0) {
                    sendTcp(peer, template, ipSize, port, 1001 + TCP_REQUEST.length,
                            segment.getInt(4) + 1, 0x10, NO_PAYLOAD);
                    return;
                }
                if ((segment.get(13) & 0x04) != 0) return;
                continue;
            }
            if (segment.hasRemaining()) {
                assertEquals(remoteSequence + reply.position(), segment.getInt(4));
                reply.put(segment);
                sendTcp(peer, template, ipSize, port, 1001 + TCP_REQUEST.length,
                        remoteSequence + reply.position(), 0x10, NO_PAYLOAD);
            }
        }
        assertArrayEquals(TCP_REPLY, reply.array());
    }

    private static ByteBuffer readTcp(FileDescriptor peer, byte[] template, int ipSize, int port,
            long deadline) throws Exception {
        int addressSize = ipSize == 20 ? 4 : 16;
        int sourceOffset = ipSize - 2 * addressSize;
        int destOffset = ipSize - addressSize;
        byte[] packet = new byte[1500];
        StructPollfd poll = new StructPollfd();
        poll.fd = peer;
        poll.events = (short) OsConstants.POLLIN;
        long remaining;
        byte[] sourceAddress = Arrays.copyOfRange(template, sourceOffset, destOffset);
        byte[] destinationAddress = Arrays.copyOfRange(template, destOffset, ipSize);
        while ((remaining = deadline - SystemClock.elapsedRealtime()) > 0
                && Os.poll(new StructPollfd[] {poll}, (int) remaining) > 0) {
            int length = Os.read(peer, packet, 0, packet.length);
            if (length < ipSize + 20 || (packet[0] & 0xf0) != (template[0] & 0xf0)
                    || packet[ipSize == 20 ? 9 : 6] != OsConstants.IPPROTO_TCP
                    || !Arrays.equals(Arrays.copyOfRange(packet, sourceOffset, destOffset), destinationAddress)
                    || !Arrays.equals(Arrays.copyOfRange(packet, destOffset, ipSize), sourceAddress)) {
                continue;
            }
            ByteBuffer segment = ByteBuffer.wrap(packet, ipSize, length - ipSize).slice();
            if (Short.toUnsignedInt(segment.getShort(0)) == TCP_PORT
                    && Short.toUnsignedInt(segment.getShort(2)) == port) {
                return segment;
            }
        }
        throw new AssertionError("No matching TCP segment before the fixture deadline");
    }

    private static void sendTcp(FileDescriptor peer, byte[] template, int ipSize, int port,
            int sequence, int acknowledgment, int flags, byte[] payload) throws Exception {
        int tcpSize = 20 + payload.length;
        ByteBuffer packet = ByteBuffer.allocate(ipSize + tcpSize);
        packet.put(template, 0, ipSize);
        packet.putShort((short) port).putShort((short) TCP_PORT).putInt(sequence).putInt(acknowledgment)
                .put((byte) 0x50).put((byte) flags).putShort((short) 8192)
                .putShort((short) 0).putShort((short) 0).put(payload);
        if (ipSize == 20) {
            packet.putShort(2, (short) packet.capacity()).put(9, (byte) 6).putShort(10, (short) 0);
            packet.putShort(10, (short) checksum(packet.array(), 0, ipSize, 0));
        } else {
            packet.putShort(4, (short) tcpSize).put(6, (byte) 6);
        }
        int addressSize = ipSize == 20 ? 8 : 32;
        int addressSum = ~checksum(packet.array(), ipSize - addressSize, addressSize, tcpSize + 6) & 0xffff;
        packet.putShort(ipSize + 16, (short) checksum(packet.array(), ipSize, tcpSize, addressSum));
        assertEquals(packet.capacity(), Os.write(peer, packet.array(), 0, packet.capacity()));
    }

    private static int checksum(byte[] bytes, int offset, int length, int sum) {
        for (int i = 0; i < length; i++) {
            sum += Byte.toUnsignedInt(bytes[offset + i]) << (i % 2 == 0 ? 8 : 0);
        }
        while (sum >>> 16 != 0) sum = (sum & 0xffff) + (sum >>> 16);
        return ~sum & 0xffff;
    }

    private static void assertArrayEquals(byte[] expected, byte[] actual) {
        assertTrue(Arrays.equals(expected, actual));
    }

    private static void roundTrip(FileDescriptor peer, byte[] packet, int source,
            int destination, int transport, byte[] expectedReply) throws Exception {
        assertEquals(packet.length, Os.write(peer, packet, 0, packet.length));
        StructPollfd poll = new StructPollfd();
        poll.fd = peer;
        poll.events = (short) OsConstants.POLLIN;
        byte[] received = new byte[1500];
        long deadline = SystemClock.elapsedRealtime() + TIMEOUT_MS;
        long remaining;
        while ((remaining = deadline - SystemClock.elapsedRealtime()) > 0
                && Os.poll(new StructPollfd[] {poll}, (int) remaining) > 0) {
            int size = Os.read(peer, received, 0, received.length);
            if (size < transport + 8 || (received[0] & 0xf0) != (packet[0] & 0xf0)
                    || received[transport == 20 ? 9 : 6] != OsConstants.IPPROTO_UDP) {
                continue;
            }
            ByteBuffer expected = ByteBuffer.wrap(packet);
            ByteBuffer candidate = ByteBuffer.wrap(received);
            if (!Arrays.equals(Arrays.copyOfRange(packet, destination, transport),
                    Arrays.copyOfRange(received, source, destination))
                    || !Arrays.equals(Arrays.copyOfRange(packet, source, destination),
                    Arrays.copyOfRange(received, destination, transport))
                    || expected.getShort(transport) != candidate.getShort(transport + 2)
                    || expected.getShort(transport + 2) != candidate.getShort(transport)) {
                continue;
            }
            assertEquals("Unexpected fixture reply packet "
                    + Arrays.toString(Arrays.copyOf(received, size)),
                    transport + 8 + expectedReply.length, size);
            assertArrayEquals(expectedReply, Arrays.copyOfRange(received, transport + 8, size));
            return;
        }
        fail("Native tunnel did not return the expected UDP reply");
    }

    private static boolean containsZero(byte[] values) {
        for (byte value : values) if (value == 0) return true;
        return false;
    }

    private static byte[] hex(String value) {
        byte[] bytes = new byte[value.length() / 2];
        for (int i = 0; i < bytes.length; i++) {
            bytes[i] = (byte) Integer.parseInt(value.substring(i * 2, i * 2 + 2), 16);
        }
        return bytes;
    }
}
