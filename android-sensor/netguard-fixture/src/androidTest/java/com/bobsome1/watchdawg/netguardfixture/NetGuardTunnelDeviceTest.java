package com.bobsome1.watchdawg.netguardfixture;

import android.os.ParcelFileDescriptor;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructPollfd;
import android.test.InstrumentationTestCase;

import hev.htproxy.TProxyService;

import java.io.DataInputStream;
import java.io.File;
import java.io.FileDescriptor;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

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

    public void testDualStackUdpInAndroidProcess() throws Exception {
        InetAddress loopback = InetAddress.getByAddress(new byte[] {127, 0, 0, 1});
        ExecutorService fixture = Executors.newSingleThreadExecutor();
        File config = File.createTempFile("netguard-fixture-", ".yml",
                getInstrumentation().getTargetContext().getCacheDir());
        FileDescriptor tunnel = new FileDescriptor();
        FileDescriptor peer = new FileDescriptor();
        Os.socketpair(OsConstants.AF_UNIX, OsConstants.SOCK_DGRAM, 0, tunnel, peer);
        try (ServerSocket server = new ServerSocket(0, 3, loopback);
             ParcelFileDescriptor fd = ParcelFileDescriptor.dup(tunnel)) {
            server.setSoTimeout(TIMEOUT_MS);
            Future<?> socks = fixture.submit(() -> {
                relay(server, loopback, IPV4_PACKET, 12, 16, 20, PAYLOAD);
                relay(server, loopback, IPV6_PACKET, 8, 24, 40, PAYLOAD);
                relay(server, loopback, DNS_QUERY_PACKET, 12, 16, 20, DNS_NXDOMAIN);
                return null;
            });
            Files.write(config.toPath(), ("tunnel:\n  mtu: 1500\n  ipv4: 198.18.0.1\n"
                    + "  ipv6: 'fd00::1'\nsocks5:\n  address: 127.0.0.1\n  port: "
                    + server.getLocalPort() + "\n  udp: 'udp'\nmisc:\n  log-level: error\n"
                    + "  connect-timeout: 3000\n").getBytes(StandardCharsets.US_ASCII));
            assertTrue(TProxyService.TProxyStartService(config.getAbsolutePath(), fd.getFd()));
            try {
                roundTrip(peer, IPV4_PACKET, 12, 16, 20, PAYLOAD);
                roundTrip(peer, IPV6_PACKET, 8, 24, 40, PAYLOAD);
                roundTrip(peer, DNS_QUERY_PACKET, 12, 16, 20, DNS_NXDOMAIN);
                socks.get(TIMEOUT_MS, TimeUnit.MILLISECONDS);
            } finally {
                assertTrue(TProxyService.TProxyStopService());
                assertFalse(TProxyService.TProxyIsRunning());
            }
        } finally {
            fixture.shutdownNow();
            Os.close(peer);
            Os.close(tunnel);
            Files.deleteIfExists(config.toPath());
        }
    }

    private static void relay(ServerSocket server, InetAddress loopback, byte[] packet,
            int source, int destination, int transport, byte[] reply) throws Exception {
        try (Socket control = server.accept(); DatagramSocket relay = new DatagramSocket(0, loopback)) {
            control.setSoTimeout(TIMEOUT_MS);
            relay.setSoTimeout(TIMEOUT_MS);
            DataInputStream input = new DataInputStream(control.getInputStream());
            assertEquals(5, input.readUnsignedByte());
            byte[] methods = new byte[input.readUnsignedByte()];
            input.readFully(methods);
            assertTrue("fixture client supports no-auth SOCKS", containsZero(methods));
            control.getOutputStream().write(new byte[] {5, 0});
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

    private static void roundTrip(FileDescriptor peer, byte[] packet, int source,
            int destination, int transport, byte[] expectedReply) throws Exception {
        assertEquals(packet.length, Os.write(peer, packet, 0, packet.length));
        StructPollfd poll = new StructPollfd();
        poll.fd = peer;
        poll.events = (short) OsConstants.POLLIN;
        assertEquals("tunnel must return a packet", 1, Os.poll(new StructPollfd[] {poll}, TIMEOUT_MS));
        byte[] received = new byte[256];
        int size = Os.read(peer, received, 0, received.length);
        assertEquals(transport + 8 + expectedReply.length, size);
        assertTrue(Arrays.equals(Arrays.copyOfRange(packet, destination, transport),
                Arrays.copyOfRange(received, source, destination)));
        assertTrue(Arrays.equals(Arrays.copyOfRange(packet, source, destination),
                Arrays.copyOfRange(received, destination, transport)));
        assertTrue(Arrays.equals(Arrays.copyOfRange(packet, transport + 2, transport + 4),
                Arrays.copyOfRange(received, transport, transport + 2)));
        assertTrue(Arrays.equals(Arrays.copyOfRange(packet, transport, transport + 2),
                Arrays.copyOfRange(received, transport + 2, transport + 4)));
        assertTrue(Arrays.equals(expectedReply, Arrays.copyOfRange(received, transport + 8, size)));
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
