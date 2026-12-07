package com.bobsome1.watchdawg.netguardfixture;

import com.bobsome1.watchdawg.netguard.AndroidVpnConsent;
import com.bobsome1.watchdawg.netguard.NetGuardTcpTestExchange;
import android.app.UiAutomation;
import android.app.Activity;
import android.accessibilityservice.AccessibilityService;
import android.accessibilityservice.AccessibilityServiceInfo;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.RouteInfo;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.os.SystemClock;
import android.provider.Settings;
import android.test.ActivityInstrumentationTestCase2;
import android.view.View;
import android.view.ViewGroup;
import android.view.accessibility.AccessibilityNodeInfo;
import android.widget.Button;

import hev.htproxy.TProxyService;

import java.io.InputStream;
import java.io.DataInputStream;
import java.net.ConnectException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

@SuppressWarnings("deprecation")
public final class FixtureVpnDeviceTest extends ActivityInstrumentationTestCase2<FixtureVpnActivity> {
    private static final int PORT = 5300;
    private static final String PEER_PACKAGE = "com.bobsome1.watchdawg.netguardfixture.competitor";
    private static final byte[] PROBE = "NetGuard VPN fixture".getBytes(StandardCharsets.US_ASCII);

    public FixtureVpnDeviceTest() {
        super(FixtureVpnActivity.class);
    }

    public void testConsentRoutingAndLifecycle() throws Exception {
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
            AndroidVpnConsent.click(ui, "android:id/button2");
            awaitCancellation(activity);
            assertNull("Cancellation must leave the fixture stopped", FixtureVpnService.tunnel);
            assertFalse(isVpnActive(connectivity));

            click(activity, "Request fixture VPN");
            AndroidVpnConsent.click(ui, "android:id/button1");
            assertTrue("Android did not activate the fixture VPN", awaitVpn(connectivity, true));
            assertNotNull(FixtureVpnService.tunnel);
            Network fixtureNetwork = connectivity.getActiveNetwork();
            assertNotNull(fixtureNetwork);
            NetworkCapabilities capabilities = connectivity.getNetworkCapabilities(fixtureNetwork);
            assertNotNull(capabilities);
            assertTrue(capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN));
            assertFixtureRoutesAreScoped(connectivity, fixtureNetwork);
            assertAttributed(activity, fixtureNetwork, FixtureVpnService.IPV4_DESTINATION);
            assertAttributed(activity, fixtureNetwork, FixtureVpnService.IPV6_DESTINATION);

            click(activity, "Stop fixture VPN");
            assertTrue("The fixture VPN did not stop", awaitVpn(connectivity, false));
            assertNull(FixtureVpnService.tunnel);
            assertWorkerDeathRemovesVpn(activity, connectivity);
            assertSettingsRevocation(activity, connectivity, ui);
            assertSecondVpnNeedsConsent(activity, connectivity, ui);
            assertEgressObservedOnlyOutsideVpn(activity, connectivity, ui);
            assertProtectedTcpRoundTrip(activity, connectivity, ui, false, false);
            assertProtectedTcpRoundTrip(activity, connectivity, ui, true, false);
            assertProtectedTcpRoundTrip(activity, connectivity, ui, true, true);
        } finally {
            getInstrumentation().runOnMainSync(activity::stopVpn);
            // On an assertion failure, let the worker relinquish its native tunnel before
            // the other instrumentation cases can initialize theirs.
            awaitVpn(connectivity, false);
            awaitTcpStopped();
        }
    }

    private void assertProtectedTcpRoundTrip(FixtureVpnActivity activity, ConnectivityManager connectivity,
            UiAutomation ui, boolean ipv6, boolean stopNativeWorker) throws Exception {
        findUiText(ui, activity.getPackageName(), "Request fixture VPN", false);
        InetAddress loopback = InetAddress.getByName(ipv6 ? "::1" : "127.0.0.1");
        InetAddress target = InetAddress.getByName(
                ipv6 ? FixtureVpnService.IPV6_DESTINATION : FixtureVpnService.IPV4_DESTINATION);
        try (ServerSocket observer = ipv6 ? new ServerSocket(0, 1, loopback) : null) {
            FutureTask<Void> endpoint = new FutureTask<>(() -> {
                try (Socket connection = observer.accept()) {
                    assertTrue(connection.getInetAddress().isLoopbackAddress());
                    assertEquals(ipv6, connection.getInetAddress() instanceof Inet6Address);
                    connection.setSoTimeout(7000);
                    DataInputStream input = new DataInputStream(connection.getInputStream());
                    byte[] payload = new byte[NetGuardTcpTestExchange.request().length];
                    input.readFully(payload);
                    assertTrue(Arrays.equals(NetGuardTcpTestExchange.request(), payload));
                    connection.getOutputStream().write(NetGuardTcpTestExchange.reply());
                    assertEquals("Relay shutdown must close the protected TCP stream", -1, input.read());
                }
                return null;
            });
            if (observer != null) {
                observer.setSoTimeout(7000);
                new Thread(endpoint, "netguard-tcp-loopback-observer").start();
            }
            int observerPort = ipv6 ? observer.getLocalPort() : FixtureTcpPath.HOST_OBSERVER_PORT;
            getInstrumentation().runOnMainSync(() -> {
                assertNull("Existing fixture consent is required", VpnService.prepare(activity));
                activity.startForegroundService(new Intent(activity, FixtureVpnService.class)
                        .setAction(FixtureVpnService.ACTION_TCP_TEST)
                        .putExtra(FixtureVpnService.TCP_IPV6, ipv6)
                        .putExtra(FixtureVpnService.OBSERVER_PORT, observerPort));
            });
            assertTrue("Android did not activate the TCP fixture", awaitVpn(connectivity, true));
            Network vpn = connectivity.getActiveNetwork();
            assertNotNull(vpn);
            try (Socket client = new Socket()) {
                vpn.bindSocket(client);
                client.connect(new InetSocketAddress(target, FixtureTcpPath.PORT), 5000);
                client.setSoTimeout(5000);
                client.getOutputStream().write(NetGuardTcpTestExchange.request());
                byte[] response = new byte[NetGuardTcpTestExchange.reply().length];
                new DataInputStream(client.getInputStream()).readFully(response);
                assertTrue(Arrays.equals(NetGuardTcpTestExchange.reply(), response));
                client.setSoTimeout(150);
                try {
                    client.getInputStream().read();
                    fail("The authorized TCP stream must stay open before revocation");
                } catch (SocketTimeoutException expected) {
                    // The stream is still open and has no further approved payload.
                }

                try (Socket denied = new Socket()) {
                    vpn.bindSocket(denied);
                    denied.connect(new InetSocketAddress(target, FixtureTcpPath.PORT + 1), 700);
                    fail("The adjacent unapproved TCP port must not connect");
                } catch (SocketTimeoutException | ConnectException expected) {
                    // The VPN admits only the exact fixture destination and TCP port.
                }
                if (stopNativeWorker) {
                    assertTrue("The native TCP worker must be active before stopping it", TProxyService.TProxyIsRunning());
                    assertTrue("Could not stop the native TCP worker", TProxyService.TProxyStopService());
                    assertTrue("Native worker exit must remove the VPN", awaitVpn(connectivity, false));
                    endpoint.get(7, TimeUnit.SECONDS);
                } else {
                    getInstrumentation().runOnMainSync(() -> activity.startService(
                            new Intent(activity, FixtureVpnService.class).setAction(FixtureVpnService.ACTION_REVOKE_TCP)));
                    if (ipv6) endpoint.get(7, TimeUnit.SECONDS);
                    assertEquals("Revocation must keep the scoped VPN route active", vpn, connectivity.getActiveNetwork());
                    click(activity, "Stop fixture VPN");
                }
                assertTrue("The TCP fixture did not stop", awaitVpn(connectivity, false));
                assertTrue("The native worker must finish before another fixture can use it", awaitTcpStopped());
            }
        }
    }

    private void assertEgressObservedOnlyOutsideVpn(FixtureVpnActivity activity,
            ConnectivityManager connectivity, UiAutomation ui) throws Exception {
        findUiText(ui, activity.getPackageName(), "Request fixture VPN", false);
        assertFalse("The first egress control requires no active VPN", isVpnActive(connectivity));
        assertDirectEcho("NETGUARD-BEFORE");
        getInstrumentation().runOnMainSync(() -> {
            assertNull("Existing fixture consent is required", VpnService.prepare(activity));
            activity.startForegroundService(new Intent(activity, FixtureVpnService.class)
                    .setAction(FixtureVpnService.ACTION_EGRESS_TEST));
        });
        assertTrue("Android did not activate the egress fixture", awaitVpn(connectivity, true));
        assertProtectedProbe("NETGUARD-ACTIVE");
        assertWifiTransitionKeepsScopedRoute(connectivity, ui);
        click(activity, "Stop fixture VPN");
        assertTrue("The second egress control requires VPN teardown", awaitVpn(connectivity, false));
        assertDirectEcho("NETGUARD-AFTER");
    }

    private static void assertWifiTransitionKeepsScopedRoute(ConnectivityManager connectivity, UiAutomation ui)
            throws Exception {
        assertTrue("The hosted fixture requires an initial Wi-Fi network", awaitWifi(connectivity, true));
        try {
            setEmulatorWifi(ui, false);
            assertTrue("The emulator did not lose its Wi-Fi network", awaitWifi(connectivity, false));
            assertTrue("The scoped fixture VPN disappeared during Wi-Fi loss", isVpnActive(connectivity));
            assertProtectedProbe("NETGUARD-WIFI-LOST");
        } finally {
            setEmulatorWifi(ui, true);
        }
        assertTrue("The emulator did not restore its Wi-Fi network", awaitWifi(connectivity, true));
        assertTrue("The scoped fixture VPN disappeared during Wi-Fi restoration", isVpnActive(connectivity));
        assertProtectedProbe("NETGUARD-WIFI-RESTORED");
    }

    private static boolean awaitWifi(ConnectivityManager connectivity, boolean available) {
        long deadline = SystemClock.elapsedRealtime() + 15000;
        while (SystemClock.elapsedRealtime() < deadline) {
            boolean foundWifi = false;
            for (Network network : connectivity.getAllNetworks()) {
                NetworkCapabilities capabilities = connectivity.getNetworkCapabilities(network);
                if (capabilities != null && capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                        && !capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                    foundWifi = true;
                    break;
                }
            }
            if (foundWifi == available) return true;
            SystemClock.sleep(100);
        }
        return false;
    }

    private static void setEmulatorWifi(UiAutomation ui, boolean enabled) throws Exception {
        assertTrue("Wi-Fi transitions require the disposable Android emulator",
                "ranchu".equals(Build.HARDWARE) || "goldfish".equals(Build.HARDWARE));
        String command = enabled ? "cmd wifi set-wifi-enabled enabled" : "cmd wifi set-wifi-enabled disabled";
        try (InputStream output = new ParcelFileDescriptor.AutoCloseInputStream(ui.executeShellCommand(command))) {
            while (output.read() != -1) {
                // State verification uses ConnectivityManager.
            }
        }
    }

    private static void assertProtectedProbe(String phase) throws Exception {
        int observationsBefore = FixtureVpnService.egressObservations.get();
        try (DatagramSocket socket = new DatagramSocket()) {
            InetAddress host = InetAddress.getByName(FixtureVpnService.EGRESS_TEST_HOST);
            socket.connect(host, FixtureVpnService.EGRESS_TEST_PORT);
            byte[] probe = phase.getBytes(StandardCharsets.US_ASCII);
            socket.setSoTimeout(300);
            long deadline = SystemClock.elapsedRealtime() + 5000;
            do {
                socket.send(new DatagramPacket(probe, probe.length));
                try {
                    socket.receive(new DatagramPacket(new byte[64], 64));
                    fail("The host replied to a protected probe");
                } catch (SocketTimeoutException expected) {
                    // The CI host independently checks that it never received the probe.
                }
            } while (FixtureVpnService.egressObservations.get() == observationsBefore
                    && SystemClock.elapsedRealtime() < deadline);
            assertTrue("The fixture must observe the probe on its TUN interface",
                    FixtureVpnService.egressObservations.get() > observationsBefore);
        }
    }

    static void assertDirectEcho(String phase) throws Exception {
        byte[] expected = phase.getBytes(StandardCharsets.US_ASCII);
        DatagramPacket reply = new DatagramPacket(new byte[64], 64);
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.connect(InetAddress.getByName(FixtureVpnService.EGRESS_TEST_HOST),
                    FixtureVpnService.EGRESS_TEST_PORT);
            socket.setSoTimeout(400);
            long deadline = SystemClock.elapsedRealtime() + 5000;
            do {
                socket.send(new DatagramPacket(expected, expected.length));
                try {
                    socket.receive(reply);
                    assertTrue("The loopback observer must echo " + phase,
                            Arrays.equals(expected, Arrays.copyOf(reply.getData(), reply.getLength())));
                    return;
                } catch (SocketTimeoutException expectedTimeout) {
                    // Allow the emulator's underlying route to settle after VPN teardown.
                }
            } while (SystemClock.elapsedRealtime() < deadline);
        }
        fail("The emulator host did not echo " + phase);
    }

    private void assertSecondVpnNeedsConsent(FixtureVpnActivity activity, ConnectivityManager connectivity,
            UiAutomation ui) {
        findUiText(ui, activity.getPackageName(), "Request fixture VPN", false);
        getInstrumentation().runOnMainSync(() ->
                assertNull("Existing fixture consent is required", VpnService.prepare(activity)));
        click(activity, "Request fixture VPN");
        assertTrue("Android did not activate the first VPN", awaitVpn(connectivity, true));
        Network original = connectivity.getActiveNetwork();
        assertNotNull(original);
        Intent peer = new Intent().setClassName(PEER_PACKAGE,
                "com.bobsome1.watchdawg.netguardfixture.ConflictVpnActivity");
        getInstrumentation().runOnMainSync(() -> activity.startActivity(peer));
        try {
            findUiText(ui, PEER_PACKAGE, "Request peer VPN", true);
            AndroidVpnConsent.click(ui, "android:id/button2");
            findUiText(ui, PEER_PACKAGE, "Peer VPN stopped", false);
            assertEquals("Canceling peer consent must preserve the original VPN",
                    original, connectivity.getActiveNetwork());
            assertFalse("Canceling peer consent must not revoke the original VPN", FixtureVpnService.revoked);

            findUiText(ui, PEER_PACKAGE, "Request peer VPN", true);
            AndroidVpnConsent.click(ui, "android:id/button1");
            findUiText(ui, PEER_PACKAGE, "Peer VPN active", false);
            long deadline = SystemClock.elapsedRealtime() + 7000;
            while (SystemClock.elapsedRealtime() < deadline && (!FixtureVpnService.revoked
                    || connectivity.getNetworkCapabilities(original) != null)) {
                SystemClock.sleep(100);
            }
            assertTrue("Android must revoke the first VPN when the peer takes over", FixtureVpnService.revoked);
            assertNull("The first VPN interface must close after replacement", FixtureVpnService.tunnel);
            assertNull("Android must remove the first VPN network", connectivity.getNetworkCapabilities(original));

            findUiText(ui, PEER_PACKAGE, "Stop peer VPN", true);
            findUiText(ui, PEER_PACKAGE, "Peer VPN stopped", false);
        } finally {
            AccessibilityNodeInfo root = ui.getRootInActiveWindow();
            if (root != null && PEER_PACKAGE.contentEquals(root.getPackageName())) {
                ui.performGlobalAction(AccessibilityService.GLOBAL_ACTION_BACK);
            }
        }
    }

    /** The disposable fixture must never install a default route that could capture device traffic. */
    private static void assertFixtureRoutesAreScoped(ConnectivityManager connectivity, Network network)
            throws Exception {
        LinkProperties properties = connectivity.getLinkProperties(network);
        assertNotNull("Android did not expose VPN link properties", properties);
        boolean ipv4FixtureRoute = false;
        boolean ipv6FixtureRoute = false;
        for (RouteInfo route : properties.getRoutes()) {
            int prefix = route.getDestination().getPrefixLength();
            InetAddress address = route.getDestination().getAddress();
            assertFalse("The test fixture must not install an IPv4 default route",
                    address.getAddress().length == 4 && prefix == 0);
            assertFalse("The test fixture must not install an IPv6 default route",
                    address.getAddress().length == 16 && prefix == 0);
            if (prefix == 32 && InetAddress.getByName(FixtureVpnService.IPV4_DESTINATION).equals(address)) {
                ipv4FixtureRoute = true;
            }
            if (prefix == 128 && InetAddress.getByName(FixtureVpnService.IPV6_DESTINATION).equals(address)) {
                ipv6FixtureRoute = true;
            }
        }
        assertTrue("The scoped IPv4 fixture route is missing", ipv4FixtureRoute);
        assertTrue("The scoped IPv6 fixture route is missing", ipv6FixtureRoute);
    }

    private void assertSettingsRevocation(FixtureVpnActivity activity, ConnectivityManager connectivity,
            UiAutomation ui) {
        getInstrumentation().runOnMainSync(() ->
                assertNull("Existing fixture consent is required", VpnService.prepare(activity)));
        click(activity, "Request fixture VPN");
        assertTrue("Android did not activate the fixture VPN for revocation", awaitVpn(connectivity, true));
        Network network = connectivity.getActiveNetwork();
        assertNotNull(network);
        String label = activity.getApplicationInfo().loadLabel(activity.getPackageManager()).toString();
        getInstrumentation().runOnMainSync(() -> activity.startActivity(new Intent(Settings.ACTION_VPN_SETTINGS)));
        try {
            findUiText(ui, "com.android.settings", label, true);
            findUiText(ui, "com.android.settings", "Disconnect", true);
            long deadline = SystemClock.elapsedRealtime() + 7000;
            while (SystemClock.elapsedRealtime() < deadline && (!FixtureVpnService.revoked
                    || connectivity.getNetworkCapabilities(network) != null)) {
                SystemClock.sleep(100);
            }
            assertTrue("Android did not deliver VpnService.onRevoke", FixtureVpnService.revoked);
            assertNull("Android Settings must remove the revoked network", connectivity.getNetworkCapabilities(network));
            assertNull("The service must close the revoked interface", FixtureVpnService.tunnel);
            assertFalse(isVpnActive(connectivity));
        } finally {
            AccessibilityNodeInfo root = ui.getRootInActiveWindow();
            if (root != null && "com.android.settings".contentEquals(root.getPackageName())) {
                ui.performGlobalAction(AccessibilityService.GLOBAL_ACTION_BACK);
            }
        }
    }

    private static void findUiText(UiAutomation ui, String packageName, String text, boolean click) {
        long deadline = SystemClock.elapsedRealtime() + 7000;
        while (SystemClock.elapsedRealtime() < deadline) {
            AccessibilityNodeInfo root = ui.getRootInActiveWindow();
            if (root != null && packageName.contentEquals(root.getPackageName())) {
                for (AccessibilityNodeInfo match : root.findAccessibilityNodeInfosByText(text)) {
                    if (match.getText() == null || !text.equalsIgnoreCase(match.getText().toString())) continue;
                    if (!click) return;
                    AccessibilityNodeInfo button = match;
                    while (button != null) {
                        if (button.isClickable() && button.performAction(AccessibilityNodeInfo.ACTION_CLICK)) return;
                        button = button.getParent();
                    }
                }
            }
            SystemClock.sleep(100);
        }
        fail(packageName + " did not offer " + text);
    }

    private void assertWorkerDeathRemovesVpn(FixtureVpnActivity activity, ConnectivityManager connectivity)
            throws Exception {
        Intent worker = new Intent(activity, FixtureVpnWorkerService.class);
        getInstrumentation().runOnMainSync(() -> {
            assertNull("Worker must use the fixture's existing platform consent", VpnService.prepare(activity));
            activity.startForegroundService(worker);
        });
        try {
            assertTrue("Android did not activate the separate VPN worker", awaitPlatformVpn(connectivity, true));
            Network workerNetwork = connectivity.getActiveNetwork();
            assertNotNull(workerNetwork);
            assertAttributed(activity, workerNetwork, FixtureVpnService.IPV4_DESTINATION);
            assertAttributed(activity, workerNetwork, FixtureVpnService.IPV6_DESTINATION);
            getInstrumentation().runOnMainSync(() -> activity.startService(
                    new Intent(worker).setAction(FixtureVpnWorkerService.ACTION_KILL_WORKER)));
            long deadline = SystemClock.elapsedRealtime() + 7000;
            while (SystemClock.elapsedRealtime() < deadline && (isVpnActive(connectivity)
                    || connectivity.getNetworkCapabilities(workerNetwork) != null)) {
                SystemClock.sleep(100);
            }
            assertFalse("The fixture VPN remained active after worker death", isVpnActive(connectivity));
            assertNull("Android must remove the VPN worker's network",
                    connectivity.getNetworkCapabilities(workerNetwork));
        } finally {
            getInstrumentation().runOnMainSync(() -> activity.startService(
                    new Intent(worker).setAction(FixtureVpnService.ACTION_STOP)));
        }
    }

    private static boolean awaitPlatformVpn(ConnectivityManager connectivity, boolean active) {
        long deadline = SystemClock.elapsedRealtime() + 7000;
        while (SystemClock.elapsedRealtime() < deadline) {
            if (isVpnActive(connectivity) == active) return true;
            SystemClock.sleep(100);
        }
        return false;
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

    private static boolean awaitTcpStopped() {
        long deadline = SystemClock.elapsedRealtime() + 5000;
        while (!FixtureVpnService.tcpStopped && SystemClock.elapsedRealtime() < deadline) {
            SystemClock.sleep(100);
        }
        return FixtureVpnService.tcpStopped;
    }

    private static boolean awaitVpn(ConnectivityManager manager, boolean active) {
        long deadline = SystemClock.elapsedRealtime() + 7000;
        while (SystemClock.elapsedRealtime() < deadline) {
            if (isVpnActive(manager) == active && (FixtureVpnService.tunnel != null) == active) return true;
            SystemClock.sleep(100);
        }
        return false;
    }

    private void assertAttributed(Activity activity, Network network,
            String destination) throws Exception {
        InetAddress target = InetAddress.getByName(destination);
        CountDownLatch received = new CountDownLatch(1);
        AtomicReference<Intent> observation = new AtomicReference<>();
        BroadcastReceiver receiver = new BroadcastReceiver() {
            @Override public void onReceive(Context context, Intent intent) {
                if (intent.getIntExtra("remotePort", 0) == PORT &&
                        target.getHostAddress().equals(intent.getStringExtra("remoteAddress"))) {
                    observation.set(intent);
                    received.countDown();
                }
            }
        };
        IntentFilter filter = new IntentFilter(FixtureVpnService.ACTION_FLOW);
        if (Build.VERSION.SDK_INT >= 33) activity.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED);
        else activity.registerReceiver(receiver, filter);
        try (DatagramSocket sender = new DatagramSocket()) {
            network.bindSocket(sender);
            DatagramPacket probe = new DatagramPacket(PROBE, PROBE.length, target, PORT);
            // Android can report the VPN as active before its routes deliver the first packet.
            long deadline = SystemClock.elapsedRealtime() + 5000;
            while (received.getCount() != 0 && SystemClock.elapsedRealtime() < deadline) {
                sender.send(probe);
                received.await(200, TimeUnit.MILLISECONDS);
            }
            assertTrue("Active VPN did not attribute the UDP flow for " + destination,
                    received.getCount() == 0);
            Intent result = observation.get();
            assertNotNull("Flow-owner observation missing", result);
            assertEquals("Android must attribute the active VPN tuple to the app socket",
                    Process.myUid(), result.getIntExtra("uid", Process.INVALID_UID));
            assertEquals(sender.getLocalPort(), result.getIntExtra("localPort", 0));
            assertEquals(PORT, result.getIntExtra("remotePort", 0));
            InetAddress local = InetAddress.getByName(result.getStringExtra("localAddress"));
            assertEquals("Android must report a local tuple in the expected address family",
                    target.getAddress().length, local.getAddress().length);
            assertTrue(target.equals(InetAddress.getByName(result.getStringExtra("remoteAddress"))));
        } finally {
            activity.unregisterReceiver(receiver);
        }
    }
}
