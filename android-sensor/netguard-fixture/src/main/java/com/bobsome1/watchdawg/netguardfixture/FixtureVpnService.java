package com.bobsome1.watchdawg.netguardfixture;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructPollfd;
import android.util.Log;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.concurrent.atomic.AtomicInteger;
import hev.htproxy.TProxyService;

public class FixtureVpnService extends VpnService {
    static final String IPV4_DESTINATION = "198.51.100.7";
    static final String IPV6_DESTINATION = "2001:db8::7";
    static final String ACTION_STOP = "com.bobsome1.watchdawg.netguardfixture.STOP";
    static final String ACTION_FLOW = "com.bobsome1.watchdawg.netguardfixture.FLOW_ATTRIBUTION";
    private static final String CHANNEL = "netguard-fixture";
    static volatile ParcelFileDescriptor tunnel;
    static volatile boolean revoked;
    static final String ACTION_EGRESS_TEST = "com.bobsome1.watchdawg.netguardfixture.EGRESS_TEST";
    static final String ACTION_TCP_TEST = "com.bobsome1.watchdawg.netguardfixture.TCP_TEST";
    static final String ACTION_REVOKE_TCP = "com.bobsome1.watchdawg.netguardfixture.REVOKE_TCP";
    static final String OBSERVER_PORT = "observer_port";
    static final String TCP_IPV6 = "tcp_ipv6";
    static volatile boolean tcpStopped = true;
    static final String EGRESS_TEST_HOST = "10.0.2.2";
    static final int EGRESS_TEST_PORT = 51883;
    static final AtomicInteger egressObservations = new AtomicInteger();
    private boolean egressTest;
    private volatile boolean stopping;
    private volatile Thread reader;
    private volatile FixtureTcpPath tcpPath;

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            closeFixture();
            stopForeground(STOP_FOREGROUND_REMOVE);
            stopSelf(startId);
            return START_NOT_STICKY;
        }
        if (intent != null && ACTION_REVOKE_TCP.equals(intent.getAction())) {
            FixtureTcpPath path = tcpPath;
            if (path != null) path.closeRelay();
            return START_NOT_STICKY;
        }
        boolean tcpTest = intent != null && ACTION_TCP_TEST.equals(intent.getAction());
        int observerPort = tcpTest ? intent.getIntExtra(OBSERVER_PORT, 0) : 0;
        if (tcpTest && ((!"ranchu".equals(Build.HARDWARE) && !"goldfish".equals(Build.HARDWARE))
                || observerPort < 1 || observerPort > 65535)) {
            stopSelf(startId);
            return START_NOT_STICKY;
        }
        NotificationManager notifications = getSystemService(NotificationManager.class);
        notifications.createNotificationChannel(new NotificationChannel(
                CHANNEL, "NetGuard fixture", NotificationManager.IMPORTANCE_LOW));
        startForeground(1, new Notification.Builder(this, CHANNEL)
                .setContentTitle("NetGuard test VPN")
                .setSmallIcon(android.R.drawable.stat_sys_warning)
                .build());
        try {
            establishFixture(intent != null && ACTION_EGRESS_TEST.equals(intent.getAction()));
            if (tunnel == null) {
                stopSelf();
            } else if (reader == null || !reader.isAlive()) {
                stopping = false;
                tcpStopped = !tcpTest;
                ParcelFileDescriptor descriptor = tunnel;
                FixtureTcpPath path = tcpTest
                        ? new FixtureTcpPath(this, observerPort, intent.getBooleanExtra(TCP_IPV6, false))
                        : null;
                tcpPath = path;
                reader = new Thread(path != null ? () -> runTcp(descriptor, path) : this::readTunnel,
                        "netguard-vpn-fixture");
                reader.start();
            }
        } catch (RuntimeException | android.content.pm.PackageManager.NameNotFoundException error) {
            Log.e("FixtureVpnService", "Could not establish test VPN", error);
            stopSelf();
        }
        return START_NOT_STICKY;
    }

    private void runTcp(ParcelFileDescriptor descriptor, FixtureTcpPath path) {
        try {
            path.run(descriptor);
        } catch (Exception error) {
            if (!stopping) Log.e("FixtureVpnService", "TCP fixture failed", error);
        } finally {
            tcpStopped = !TProxyService.TProxyIsRunning();
            if (tcpPath == path) tcpPath = null;
            getMainExecutor().execute(() -> {
                if (!stopping && tunnel == descriptor) {
                    // Android can keep the service bound until its VPN descriptor closes.
                    closeFixture();
                    stopForeground(STOP_FOREGROUND_REMOVE);
                    stopSelf();
                }
            });
        }
    }

    private synchronized void establishFixture(boolean forEgressTest)
            throws android.content.pm.PackageManager.NameNotFoundException {
        if (tunnel == null) {
            revoked = false;
            egressTest = forEgressTest;
            egressObservations.set(0);
            Builder builder = new Builder()
                    .setSession("NetGuard fixture")
                    .setMtu(1500)
                    .addAddress("198.18.0.1", 32)
                    .addAddress("fd00::1", 128)
                    .addAllowedApplication(getPackageName())
                    .addRoute(IPV4_DESTINATION, 32)
                    .addRoute(IPV6_DESTINATION, 128);
            if (getPackageName().equals("com.bobsome1.watchdawg.netguardfixture.managedvpn")) {
                builder.addAllowedApplication("com.bobsome1.watchdawg.netguardfixture");
            }
            if (egressTest) builder.addRoute(EGRESS_TEST_HOST, 32);
            tunnel = builder.establish();
        }
    }

    @Override
    public void onRevoke() {
        closeFixture();
        revoked = true;
        stopSelf();
    }

    @Override
    public void onDestroy() {
        closeFixture();
        stopForeground(STOP_FOREGROUND_REMOVE);
        super.onDestroy();
    }

    private synchronized void closeFixture() {
        stopping = true;
        ParcelFileDescriptor current = tunnel;
        tunnel = null;
        if (current != null) {
            try {
                current.close();
            } catch (IOException error) {
                Log.w("FixtureVpnService", "Could not close fixture descriptor", error);
            }
        }
        Thread currentReader = reader;
        reader = null;
        if (currentReader != null && currentReader != Thread.currentThread()) {
            currentReader.interrupt();
            try {
                currentReader.join(1000);
            } catch (InterruptedException error) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private void readTunnel() {
        byte[] packet = new byte[32768];
        ParcelFileDescriptor current = tunnel;
        if (current == null) return;
        StructPollfd poll = new StructPollfd();
        poll.fd = current.getFileDescriptor();
        poll.events = (short) OsConstants.POLLIN;
        StructPollfd[] descriptors = {poll};
        try {
            while (!stopping) {
                if (Os.poll(descriptors, 250) == 0) continue;
                if (stopping) return;
                if ((poll.revents & OsConstants.POLLIN) == 0) {
                    throw new IOException("TUN became unavailable");
                }
                int length = Os.read(poll.fd, packet, 0, packet.length);
                if (length <= 0) continue;
                Flow flow = parseUdpFlow(packet, length, egressTest);
                if (flow == null) continue;
                if (egressTest && flow.remote.getPort() == EGRESS_TEST_PORT) {
                    egressObservations.incrementAndGet();
                    continue;
                }
                int owner = getSystemService(ConnectivityManager.class).getConnectionOwnerUid(
                        OsConstants.IPPROTO_UDP, flow.local, flow.remote);
                Intent evidence = new Intent(ACTION_FLOW).setPackage(getPackageName())
                        .putExtra("uid", owner)
                        .putExtra("localAddress", flow.local.getAddress().getHostAddress())
                        .putExtra("localPort", flow.local.getPort())
                        .putExtra("remoteAddress", flow.remote.getAddress().getHostAddress())
                        .putExtra("remotePort", flow.remote.getPort());
                sendBroadcast(evidence);
            }
        } catch (Exception error) {
            if (!stopping) Log.e("FixtureVpnService", "Active VPN flow attribution failed", error);
        }
    }

    private static Flow parseUdpFlow(byte[] packet, int size, boolean forEgressTest) throws Exception {
        if (size < 28) return null;
        int version = (packet[0] >>> 4) & 0x0f;
        int addressOffset;
        int addressLength;
        int transportOffset;
        if (version == 4) {
            int headerLength = (packet[0] & 0x0f) * 4;
            int totalLength = u16(packet, 2);
            if (headerLength < 20 || totalLength > size || totalLength < headerLength + 8
                    || (packet[9] & 0xff) != OsConstants.IPPROTO_UDP
                    || (u16(packet, 6) & 0x3fff) != 0) return null;
            addressOffset = 16;
            addressLength = 4;
            transportOffset = headerLength;
        } else if (version == 6) {
            int totalLength = 40 + u16(packet, 4);
            if (size < 48 || totalLength > size || (packet[6] & 0xff) != OsConstants.IPPROTO_UDP) return null;
            addressOffset = 24;
            addressLength = 16;
            transportOffset = 40;
        } else {
            return null;
        }

        byte[] source = new byte[addressLength];
        byte[] destination = new byte[addressLength];
        System.arraycopy(packet, version == 4 ? 12 : 8, source, 0, addressLength);
        System.arraycopy(packet, addressOffset, destination, 0, addressLength);
        InetAddress destinationAddress = InetAddress.getByAddress(destination);
        int sourcePort = u16(packet, transportOffset);
        int destinationPort = u16(packet, transportOffset + 2);
        boolean attribution = destinationPort == 5300
                && (destinationAddress.equals(InetAddress.getByName(IPV4_DESTINATION))
                || destinationAddress.equals(InetAddress.getByName(IPV6_DESTINATION)));
        boolean egress = forEgressTest && destinationPort == EGRESS_TEST_PORT
                && destinationAddress.equals(InetAddress.getByName(EGRESS_TEST_HOST));
        if (sourcePort == 0 || (!attribution && !egress)) return null;
        return new Flow(new InetSocketAddress(InetAddress.getByAddress(source), sourcePort),
                new InetSocketAddress(destinationAddress, destinationPort));
    }

    private static int u16(byte[] bytes, int offset) {
        return ((bytes[offset] & 0xff) << 8) | (bytes[offset + 1] & 0xff);
    }

    private static final class Flow {
        final InetSocketAddress local;
        final InetSocketAddress remote;
        Flow(InetSocketAddress local, InetSocketAddress remote) {
            this.local = local;
            this.remote = remote;
        }
    }
}
