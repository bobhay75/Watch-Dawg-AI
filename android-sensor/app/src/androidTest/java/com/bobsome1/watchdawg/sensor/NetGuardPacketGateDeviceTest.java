package com.bobsome1.watchdawg.sensor;

import android.accessibilityservice.AccessibilityServiceInfo;
import android.app.UiAutomation;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.Build;
import android.os.SystemClock;
import android.test.ActivityInstrumentationTestCase2;
import android.view.accessibility.AccessibilityNodeInfo;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.function.BooleanSupplier;

@SuppressWarnings("deprecation")
public final class NetGuardPacketGateDeviceTest extends ActivityInstrumentationTestCase2<DeepSentinelActivity> {
    public NetGuardPacketGateDeviceTest() {
        super(DeepSentinelActivity.class);
    }

    public void testRulesUseAndroidOwnerForRealPackets() throws Exception {
        assertTrue("Use only the disposable Android emulator",
                "ranchu".equals(Build.HARDWARE) || "goldfish".equals(Build.HARDWARE));
        DeepSentinelActivity activity = getActivity();
        ConnectivityManager connectivity = activity.getSystemService(ConnectivityManager.class);
        assertNull("The emulator must start without an active VPN", activeVpn(connectivity));
        UiAutomation ui = getInstrumentation().getUiAutomation();
        AccessibilityServiceInfo info = ui.getServiceInfo();
        info.flags |= AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS;
        ui.setServiceInfo(info);
        getInstrumentation().runOnMainSync(() -> {
            Intent consent = VpnService.prepare(activity);
            assertNotNull("Use an emulator without prior authorization for the debug probe", consent);
            activity.startActivityForResult(consent, 5310);
        });
        approve(ui);

        Intent service = new Intent(activity, NetGuardProbeService.class);
        try {
            waitForProbeActivity(ui, activity.getPackageName());
            getInstrumentation().runOnMainSync(() -> {
                assertNull("Android must authorize the probe before starting it", VpnService.prepare(activity));
                activity.startForegroundService(service);
            });
            Network vpn = awaitVpn(connectivity, true);
            assertNotNull("Android did not activate the debug VPN", vpn);
            for (String destination : new String[] {NetGuardProbeService.IPV4, NetGuardProbeService.IPV6}) {
                assertDecision(vpn, destination, NetGuardProbeService.ALLOWED_PORT, "ALLOWED_BY_RULE");
                assertDecision(vpn, destination, NetGuardProbeService.ALLOWED_PORT + 1, "DEFAULT_DENY");
            }
            assertRelayLifecycle(activity, service, vpn);
            assertDecision(vpn, NetGuardProbeService.IPV4, NetGuardProbeService.ALLOWED_PORT, "ALLOWED_BY_RULE");
        } finally {
            getInstrumentation().runOnMainSync(() ->
                    activity.startService(new Intent(service).setAction(NetGuardProbeService.STOP)));
            assertNull("The debug probe must remove its VPN when stopped", awaitVpn(connectivity, false));
        }
    }

    private void assertRelayLifecycle(DeepSentinelActivity activity, Intent service, Network vpn)
            throws Exception {
        InetAddress target = InetAddress.getByName(NetGuardProbeService.RELAY_HOST);
        try (DatagramSocket sender = new DatagramSocket(); DatagramSocket peer = new DatagramSocket()) {
            vpn.bindSocket(sender);
            sender.connect(target, NetGuardProbeService.RELAY_PORT);
            sender.setSoTimeout(450);
            vpn.bindSocket(peer);
            peer.connect(target, NetGuardProbeService.RELAY_PORT);
            peer.setSoTimeout(450);
            assertReply(sender, "NETGUARD-FORWARDED", "NETGUARD-RETURN");

            getInstrumentation().runOnMainSync(() -> activity.startService(
                    new Intent(service).setAction(NetGuardProbeService.REVOKE_RELAY)));
            awaitRelayState("The service must close the revoked relay", () -> NetGuardProbeService.relayRevoked);
            assertRelayDenied(sender, "NETGUARD-REVOKED");

            getInstrumentation().runOnMainSync(() -> activity.startService(
                    new Intent(service).setAction(NetGuardProbeService.START_RELAY_LEASE)
                            .putExtra(NetGuardProbeService.LOCAL_PORT, sender.getLocalPort())
                            .putExtra(NetGuardProbeService.PEER_PORT, peer.getLocalPort())));
            awaitRelayState("The foreground fixture must acquire a temporary lease",
                    () -> NetGuardProbeService.relayLeaseStarted);
            assertReply(sender, "NETGUARD-LEASE", "NETGUARD-LEASE-RETURN");
            assertReply(peer, "NETGUARD-LEASE-PEER", "NETGUARD-PEER-RETURN");
            getInstrumentation().runOnMainSync(() -> activity.startService(
                    new Intent(service).setAction(NetGuardProbeService.REVOKE_FIXTURE_FLOW)
                            .putExtra(NetGuardProbeService.LOCAL_PORT, peer.getLocalPort())));
            awaitRelayState("The service must close only the revoked flow",
                    () -> NetGuardProbeService.relayFlowRevoked);
            assertRelayDenied(peer, "NETGUARD-FLOW-REVOKED");
            assertReply(sender, "NETGUARD-SURVIVOR", "NETGUARD-SURVIVOR-RETURN");

            // Send no packets until the service independently observes expiry and closes the socket.
            awaitRelayState("The service must close the expired relay while idle",
                    () -> NetGuardProbeService.relayExpired);
            assertRelayDenied(sender, "NETGUARD-EXPIRED");
            assertRelayDenied(peer, "NETGUARD-EXPIRED-PEER");
        }
    }

    private static void awaitRelayState(String message, BooleanSupplier condition) {
        long deadline = SystemClock.elapsedRealtime() + 7000;
        while (!condition.getAsBoolean() && SystemClock.elapsedRealtime() < deadline) {
            SystemClock.sleep(100);
        }
        assertTrue(message, condition.getAsBoolean());
    }

    private static void assertReply(DatagramSocket sender, String marker, String response) throws Exception {
        byte[] probe = marker.getBytes(StandardCharsets.US_ASCII);
        byte[] expectedReply = response.getBytes(StandardCharsets.US_ASCII);
        DatagramPacket reply = new DatagramPacket(new byte[64], 64);
        long deadline = SystemClock.elapsedRealtime() + 5000;
        do {
            sender.send(new DatagramPacket(probe, probe.length));
            try {
                sender.receive(reply);
                if (!Arrays.equals(expectedReply, Arrays.copyOf(reply.getData(), reply.getLength()))) continue;
                assertTrue("Allowed flow must send through a protected socket", NetGuardProbeService.relaySent);
                return;
            } catch (SocketTimeoutException expectedTimeout) {
                // Wait for the emulator's VPN route and protected socket to be usable.
            }
        } while (SystemClock.elapsedRealtime() < deadline);
        fail("The reply must return through the debug VPN to the client for " + marker);
    }

    private static void assertRelayDenied(DatagramSocket sender, String marker) throws Exception {
        NetGuardProbeService.lastDecision = null;
        byte[] probe = marker.getBytes(StandardCharsets.US_ASCII);
        long deadline = SystemClock.elapsedRealtime() + 5000;
        do {
            sender.send(new DatagramPacket(probe, probe.length));
            SystemClock.sleep(100);
        } while (!"DEFAULT_DENY".equals(NetGuardProbeService.lastDecision)
                && SystemClock.elapsedRealtime() < deadline);
        assertEquals("The same client flow must be denied for " + marker,
                "DEFAULT_DENY", NetGuardProbeService.lastDecision);
    }

    private static void approve(UiAutomation ui) {
        long deadline = SystemClock.elapsedRealtime() + 7000;
        while (SystemClock.elapsedRealtime() < deadline) {
            AccessibilityNodeInfo root = ui.getRootInActiveWindow();
            if (root != null && "com.android.vpndialogs".contentEquals(root.getPackageName())) {
                for (AccessibilityNodeInfo button : root.findAccessibilityNodeInfosByViewId("android:id/button1")) {
                    if (button.performAction(AccessibilityNodeInfo.ACTION_CLICK)) return;
                }
            }
            SystemClock.sleep(100);
        }
        fail("Android VPN consent did not offer approval");
    }

    private static void waitForProbeActivity(UiAutomation ui, String packageName) {
        long deadline = SystemClock.elapsedRealtime() + 7000;
        while (SystemClock.elapsedRealtime() < deadline) {
            AccessibilityNodeInfo root = ui.getRootInActiveWindow();
            if (root != null && packageName.contentEquals(root.getPackageName())) return;
            SystemClock.sleep(100);
        }
        fail("The debug activity did not return to the foreground");
    }

    private static Network activeVpn(ConnectivityManager manager) {
        Network candidate = manager.getActiveNetwork();
        NetworkCapabilities caps = candidate == null ? null : manager.getNetworkCapabilities(candidate);
        return caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ? candidate : null;
    }

    private static Network awaitVpn(ConnectivityManager manager, boolean active) {
        long deadline = SystemClock.elapsedRealtime() + 7000;
        do {
            Network network = activeVpn(manager);
            if ((network != null) == active) return network;
            SystemClock.sleep(100);
        } while (SystemClock.elapsedRealtime() < deadline);
        return activeVpn(manager);
    }

    private static void assertDecision(Network vpn, String destination, int port, String expected) throws Exception {
        NetGuardProbeService.lastDecision = null;
        byte[] probe = {0x57, 0x44};
        try (DatagramSocket sender = new DatagramSocket()) {
            vpn.bindSocket(sender);
            DatagramPacket packet = new DatagramPacket(probe, probe.length, InetAddress.getByName(destination), port);
            long deadline = SystemClock.elapsedRealtime() + 5000;
            do {
                sender.send(packet);
                SystemClock.sleep(100);
                if (expected.equals(NetGuardProbeService.lastDecision)) return;
            } while (SystemClock.elapsedRealtime() < deadline);
            assertEquals(destination + ":" + port, expected, NetGuardProbeService.lastDecision);
        }
    }
}
