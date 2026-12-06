package com.bobsome1.watchdawg.netguardfixture;

import android.app.UiAutomation;
import android.app.Activity;
import android.accessibilityservice.AccessibilityServiceInfo;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.os.SystemClock;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructPollfd;
import android.test.ActivityInstrumentationTestCase2;
import android.view.View;
import android.view.ViewGroup;
import android.view.accessibility.AccessibilityNodeInfo;
import android.widget.Button;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

@SuppressWarnings("deprecation")
public final class FixtureVpnDeviceTest extends ActivityInstrumentationTestCase2<FixtureVpnActivity> {
    private static final int PORT = 5300;
    private static final byte[] PROBE = "NetGuard VPN fixture".getBytes(StandardCharsets.US_ASCII);

    public FixtureVpnDeviceTest() {
        super(FixtureVpnActivity.class);
    }

    public void testConsentAndScopedDualStackRouting() throws Exception {
        assertTrue("Scope this test to the disposable Android emulator",
                "ranchu".equals(Build.HARDWARE) || "goldfish".equals(Build.HARDWARE));
        FixtureVpnActivity activity = getActivity();
        ConnectivityManager connectivity = activity.getSystemService(ConnectivityManager.class);
        assertFalse(isVpnActive(connectivity));
        UiAutomation ui = getInstrumentation().getUiAutomation();
        AccessibilityServiceInfo info = ui.getServiceInfo();
        info.flags |= AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS;
        ui.setServiceInfo(info);

        try {
            click(activity, "Request fixture VPN");
            consent(ui, "android:id/button2");
            awaitCancellation(activity);
            assertNull("Cancellation must leave the fixture stopped", FixtureVpnService.tunnel);
            assertFalse(isVpnActive(connectivity));

            click(activity, "Request fixture VPN");
            consent(ui, "android:id/button1");
            assertTrue("Android did not activate the fixture VPN", awaitVpn(connectivity, true));
            ParcelFileDescriptor tunnel = FixtureVpnService.tunnel;
            assertNotNull(tunnel);
            Network fixtureNetwork = connectivity.getActiveNetwork();
            assertNotNull(fixtureNetwork);
            NetworkCapabilities capabilities = connectivity.getNetworkCapabilities(fixtureNetwork);
            assertNotNull(capabilities);
            assertTrue(capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN));
            assertCaptured(connectivity, tunnel, fixtureNetwork, FixtureVpnService.IPV4_DESTINATION, 16, 20);
            assertCaptured(connectivity, tunnel, fixtureNetwork, FixtureVpnService.IPV6_DESTINATION, 24, 40);

            click(activity, "Stop fixture VPN");
            assertTrue("The fixture VPN did not stop", awaitVpn(connectivity, false));
            assertNull(FixtureVpnService.tunnel);
        } finally {
            activity.stopService(new Intent(activity, FixtureVpnService.class));
        }
    }

    private void click(FixtureVpnActivity activity, String text) {
        getInstrumentation().runOnMainSync(() -> {
            Button button = findButton(activity.getWindow().getDecorView(), text);
            assertNotNull(button);
            button.performClick();
        });
    }

    private static Button findButton(View view, String text) {
        if (view instanceof Button && text.contentEquals(((Button) view).getText())) return (Button) view;
        if (view instanceof ViewGroup) {
            ViewGroup group = (ViewGroup) view;
            for (int i = 0; i < group.getChildCount(); i++) {
                Button button = findButton(group.getChildAt(i), text);
                if (button != null) return button;
            }
        }
        return null;
    }

    private static void consent(UiAutomation ui, String buttonId) {
        long deadline = SystemClock.elapsedRealtime() + 7000;
        while (SystemClock.elapsedRealtime() < deadline) {
            AccessibilityNodeInfo root = ui.getRootInActiveWindow();
            if (root != null && "com.android.vpndialogs".contentEquals(root.getPackageName())) {
                for (AccessibilityNodeInfo button : root.findAccessibilityNodeInfosByViewId(buttonId)) {
                    if (button.performAction(AccessibilityNodeInfo.ACTION_CLICK)) return;
                }
            }
            SystemClock.sleep(100);
        }
        fail("Android VPN consent dialog did not offer " + buttonId);
    }

    private static void awaitCancellation(FixtureVpnActivity activity) {
        long deadline = SystemClock.elapsedRealtime() + 5000;
        while (activity.lastConsentResult == null && SystemClock.elapsedRealtime() < deadline) {
            SystemClock.sleep(100);
        }
        assertEquals(Integer.valueOf(Activity.RESULT_CANCELED), activity.lastConsentResult);
    }

    private static boolean isVpnActive(ConnectivityManager manager) {
        Network active = manager.getActiveNetwork();
        NetworkCapabilities capabilities = active == null ? null : manager.getNetworkCapabilities(active);
        return capabilities != null && capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
    }

    private static boolean awaitVpn(ConnectivityManager manager, boolean active) {
        long deadline = SystemClock.elapsedRealtime() + 7000;
        while (SystemClock.elapsedRealtime() < deadline) {
            if (isVpnActive(manager) == active && (FixtureVpnService.tunnel != null) == active) return true;
            SystemClock.sleep(100);
        }
        return false;
    }

    private static void assertCaptured(ConnectivityManager connectivity, ParcelFileDescriptor tunnel, Network network,
            String destination, int addressOffset, int transportOffset) throws Exception {
        InetAddress target = InetAddress.getByName(destination);
        byte[] targetAddress = target.getAddress();
        int version = targetAddress.length == 4 ? 4 : 6;
        int protocolOffset = version == 4 ? 9 : 6;
        try (DatagramSocket sender = new DatagramSocket()) {
            network.bindSocket(sender);
            sender.send(new DatagramPacket(PROBE, PROBE.length, target, PORT));
            StructPollfd poll = new StructPollfd();
            poll.fd = tunnel.getFileDescriptor();
            poll.events = (short) OsConstants.POLLIN;
            byte[] packet = new byte[1500];
            long deadline = SystemClock.elapsedRealtime() + 5000;
            long remaining;
            while ((remaining = deadline - SystemClock.elapsedRealtime()) > 0
                    && Os.poll(new StructPollfd[] {poll}, (int) remaining) > 0) {
                int length = Os.read(tunnel.getFileDescriptor(), packet, 0, packet.length);
                if (length < transportOffset + 8 || (packet[0] & 255) >>> 4 != version
                        || packet[protocolOffset] != OsConstants.IPPROTO_UDP
                        || !Arrays.equals(targetAddress, Arrays.copyOfRange(packet, addressOffset, transportOffset))) {
                    continue;
                }
                int port = ((packet[transportOffset + 2] & 255) << 8) | (packet[transportOffset + 3] & 255);
                if (port == PORT) {
                    assertEquals(transportOffset + 8 + PROBE.length, length);
                    assertTrue(Arrays.equals(PROBE, Arrays.copyOfRange(packet, transportOffset + 8, length)));
                    int localPort = ((packet[transportOffset] & 255) << 8)
                            | (packet[transportOffset + 1] & 255);
                    InetAddress local = InetAddress.getByAddress(
                            Arrays.copyOfRange(packet, version == 4 ? 12 : 8, addressOffset));
                    int owner = connectivity.getConnectionOwnerUid(OsConstants.IPPROTO_UDP,
                            new InetSocketAddress(local, localPort), new InetSocketAddress(target, port));
                    assertEquals("Android must attribute the active VPN tuple to the app socket",
                            Process.myUid(), owner);
                    return;
                }
            }
            fail("UDP probe did not reach the TUN descriptor for " + destination);
        }
    }
}
