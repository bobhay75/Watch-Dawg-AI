package com.bobsome1.watchdawg.sensor;

import com.bobsome1.watchdawg.netguard.AndroidVpnConsent;
import android.accessibilityservice.AccessibilityServiceInfo;
import android.app.UiAutomation;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.os.PowerManager;
import android.os.SystemClock;
import android.test.ActivityInstrumentationTestCase2;
import android.view.accessibility.AccessibilityNodeInfo;

import java.io.InputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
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
        assertFalse("Android posture must not invent a VPN", AndroidVpnPosture.read(connectivity) == AndroidVpnPosture.VPN);
        UiAutomation ui = getInstrumentation().getUiAutomation();
        AccessibilityServiceInfo info = ui.getServiceInfo();
        info.flags |= AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS;
        ui.setServiceInfo(info);
        waitForProbeActivity(ui, activity.getPackageName());
        getInstrumentation().runOnMainSync(() -> {
            Intent consent = VpnService.prepare(activity);
            assertNotNull("Use an emulator without prior authorization for the debug probe", consent);
            activity.startActivityForResult(consent, 5310);
        });
        AndroidVpnConsent.click(ui, "android:id/button1");

        Intent service = new Intent(activity, NetGuardProbeService.class);
        int baselinePolicyDirectories = countFixturePolicyDirectories(activity);
        Network originalVpn;
        try {
            waitForProbeActivity(ui, activity.getPackageName());
            getInstrumentation().runOnMainSync(() -> {
                assertNull("Android must authorize the probe before starting it", VpnService.prepare(activity));
                activity.startForegroundService(service);
            });
            Network vpn = awaitVpn(connectivity, true);
            assertNotNull("Android did not activate the debug VPN", vpn);
            originalVpn = vpn;
            assertEquals("The VPN must use the persisted and reverified policy", 1L,
                    NetGuardProbeService.restoredPolicyRevision);
            assertEquals(AndroidVpnPosture.VPN, AndroidVpnPosture.read(connectivity));
            assertEquals(baselinePolicyDirectories + 1, countFixturePolicyDirectories(activity));
            for (String destination : new String[] {NetGuardProbeService.IPV4, NetGuardProbeService.IPV6}) {
                assertDecision(vpn, destination, NetGuardProbeService.ALLOWED_PORT, "ALLOWED_BY_RULE");
                assertDecision(vpn, destination, NetGuardProbeService.ALLOWED_PORT + 1, "DEFAULT_DENY");
            }
            assertRelayLifecycle(activity, service, vpn, ui);
            assertDecision(vpn, NetGuardProbeService.IPV4, NetGuardProbeService.ALLOWED_PORT, "ALLOWED_BY_RULE");
        } finally {
            stopProbe(activity, service, connectivity, baselinePolicyDirectories);
        }
        try {
            getInstrumentation().runOnMainSync(() -> activity.startForegroundService(service));
            Network restarted = awaitVpn(connectivity, true);
            assertNotNull("The restarted debug probe must establish a VPN", restarted);
            assertEquals("The restarted VPN must load its committed policy", 1L,
                    NetGuardProbeService.restoredPolicyRevision);
            assertFalse("Restart must establish an independent Android VPN", originalVpn.equals(restarted));
            InetAddress relayHost = InetAddress.getByName(NetGuardProbeService.RELAY_HOST);
            InetAddress tunnelSource = InetAddress.getByName("198.18.0.1");
            awaitRelayState("The restarted relay, address and exact Android route must be ready", () -> {
                LinkProperties links = connectivity.getLinkProperties(restarted);
                return "ready".equals(NetGuardProbeService.relayStage) && links != null
                        && links.getLinkAddresses().stream().anyMatch(address -> tunnelSource.equals(address.getAddress()))
                        && links.getRoutes().stream().anyMatch(route ->
                                route.getDestination().getPrefixLength() == 32 && route.matches(relayHost));
            });
            try (DatagramSocket sender = new DatagramSocket(null)) {
                restarted.bindSocket(sender);
                sender.bind(new InetSocketAddress(tunnelSource, 0));
                sender.connect(relayHost, NetGuardProbeService.RELAY_PORT);
                assertEquals("The restart probe must use the VPN source address", tunnelSource, sender.getLocalAddress());
                sender.setSoTimeout(450);
                assertReply(sender, "NETGUARD-RESTART-FORWARDED", "NETGUARD-RESTART-RETURN");
            }
        } finally {
            stopProbe(activity, service, connectivity, baselinePolicyDirectories);
        }
    }

    private void stopProbe(DeepSentinelActivity activity, Intent service, ConnectivityManager connectivity,
            int baselinePolicyDirectories) {
        getInstrumentation().runOnMainSync(() ->
                activity.startService(new Intent(service).setAction(NetGuardProbeService.STOP)));
        assertNull("The debug probe must remove its VPN when stopped", awaitVpn(connectivity, false));
        awaitRelayState("The debug probe must remove its temporary policy directory",
                () -> countFixturePolicyDirectories(activity) == baselinePolicyDirectories);
    }

    private static int countFixturePolicyDirectories(DeepSentinelActivity activity) {
        java.io.File[] directories = activity.getCacheDir().listFiles(file ->
                file.isDirectory() && file.getName().startsWith("netguard-fixture-policy-"));
        assertNotNull(directories);
        return directories.length;
    }

    private void assertRelayLifecycle(DeepSentinelActivity activity, Intent service, Network vpn, UiAutomation ui)
            throws Exception {
        InetAddress target = InetAddress.getByName(NetGuardProbeService.RELAY_HOST);
        InetSocketAddress localObserver = new InetSocketAddress(InetAddress.getByName("::1"),
                NetGuardProbeService.RELAY_PORT);
        try (DatagramSocket sender = new DatagramSocket();
                DatagramSocket peer = new DatagramSocket();
                DatagramSocket ipv6 = new DatagramSocket();
                DatagramSocket observer = new DatagramSocket(localObserver)) {
            vpn.bindSocket(sender);
            sender.connect(target, NetGuardProbeService.RELAY_PORT);
            sender.setSoTimeout(450);
            vpn.bindSocket(peer);
            peer.connect(target, NetGuardProbeService.RELAY_PORT);
            peer.setSoTimeout(450);
            assertReply(sender, "NETGUARD-FORWARDED", "NETGUARD-RETURN");
            byte[] binary = new byte[32];
            new java.security.SecureRandom().nextBytes(binary);
            binary[0] = 0;
            assertReply(sender, binary, binary, "binary UDP datagram");
            vpn.bindSocket(ipv6);
            ipv6.connect(InetAddress.getByName(NetGuardProbeService.RELAY_IPV6), NetGuardProbeService.DNS_PORT);
            ipv6.setSoTimeout(450);
            assertRelayDenied(ipv6, dnsQuery("blocked", 0x49), "DNS_QUERY_DENIED");
            assertIpv6DnsRoundTrip(ipv6, observer);
            assertIpv4DnsRoundTrip(activity, service, vpn, target);

            byte[] pendingQuestion = dnsQuery("fixture", 0x48);
            ipv6.send(new DatagramPacket(pendingQuestion, pendingQuestion.length));
            DatagramPacket pendingProbe = new DatagramPacket(new byte[64], 64);
            long observationDeadline = SystemClock.elapsedRealtime() + 5000;
            boolean observedPendingQuestion;
            do {
                pendingProbe.setLength(pendingProbe.getData().length);
                observer.receive(pendingProbe);
                observedPendingQuestion = Arrays.equals(pendingQuestion,
                        Arrays.copyOf(pendingProbe.getData(), pendingProbe.getLength()));
            } while (!observedPendingQuestion && SystemClock.elapsedRealtime() < observationDeadline);
            assertTrue("The observer must receive the authorized question before revocation", observedPendingQuestion);

            getInstrumentation().runOnMainSync(() -> activity.startService(
                    new Intent(service).setAction(NetGuardProbeService.REVOKE_RELAY)));
            awaitRelayState("The service must close the revoked relay", () -> NetGuardProbeService.relayRevoked);
            byte[] delayedResponse = pendingQuestion.clone();
            delayedResponse[2] = (byte) 0x81;
            delayedResponse[3] = (byte) 0x83;
            observer.send(new DatagramPacket(delayedResponse, delayedResponse.length,
                    pendingProbe.getSocketAddress()));
            try {
                ipv6.receive(new DatagramPacket(new byte[64], 64));
                fail("A valid DNS reply arriving after revocation must not reach the client");
            } catch (SocketTimeoutException expected) {
                // The retired flow must not reinject the delayed reply.
            }
            long outboundBeforeDenied = NetGuardProbeService.relayOutboundPayloadBytes;
            assertTrue("Successful relay payloads must contribute to the outbound count",
                    outboundBeforeDenied >= "NETGUARD-FORWARDED".length() + dnsQuery("fixture", 0x47).length);
            assertRelayDenied(sender, "NETGUARD-REVOKED");
            assertRelayDenied(ipv6, dnsQuery("fixture", 0x48), "DEFAULT_DENY");
            assertObserverSawNoRevokedIpv6(observer);
            assertEquals("Revoked flows must add no relay bytes",
                    outboundBeforeDenied, NetGuardProbeService.relayOutboundPayloadBytes);

            startLeases(activity, service, sender, peer);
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

            long renewalStarted = SystemClock.elapsedRealtime();
            startLeases(activity, service, sender, peer);
            assertReply(sender, "NETGUARD-LEASE", "NETGUARD-LEASE-RETURN");
            assertReply(peer, "NETGUARD-LEASE-PEER", "NETGUARD-PEER-RETURN");
            PowerManager power = activity.getSystemService(PowerManager.class);
            try {
                runShell(ui, "input keyevent KEYCODE_SLEEP");
                awaitRelayState("Android must turn the screen off and retire the idle relay",
                        () -> !power.isInteractive() && NetGuardProbeService.relayExpired);
                assertTrue("Revocation must occur before the temporary leases normally expire",
                        SystemClock.elapsedRealtime() - renewalStarted < NetGuardProbeService.LEASE_MILLIS);
            } finally {
                runShell(ui, "input keyevent KEYCODE_WAKEUP");
                runShell(ui, "wm dismiss-keyguard");
            }
            awaitRelayState("Android must wake", power::isInteractive);
            waitForProbeActivity(ui, activity.getPackageName());
            assertRelayDenied(sender, "NETGUARD-SCREEN-OFF");
            assertRelayDenied(peer, "NETGUARD-SCREEN-OFF-PEER");

            try (DatagramSocket retiring = new DatagramSocket()) {
                vpn.bindSocket(retiring);
                retiring.connect(target, NetGuardProbeService.RELAY_PORT);
                retiring.setSoTimeout(450);
                startLeases(activity, service, retiring, peer);
                assertReply(retiring, "NETGUARD-LEASE", "NETGUARD-LEASE-RETURN");
                assertReply(peer, "NETGUARD-LEASE-PEER", "NETGUARD-PEER-RETURN");
                assertFalse("Both client sockets must still own their flows", NetGuardProbeService.relayIdleFlowRetired);
                retiring.close();
                awaitRelayState("Closing the client must retire its idle flow while leases remain active",
                        () -> NetGuardProbeService.relayIdleFlowRetired && NetGuardProbeService.relayLeaseStarted);
                assertReply(peer, "NETGUARD-LEASE-PEER", "NETGUARD-PEER-RETURN");
            }

            startLeases(activity, service, sender, peer);
            assertReply(peer, "NETGUARD-LEASE-PEER", "NETGUARD-PEER-RETURN");
            getInstrumentation().runOnMainSync(() -> activity.startService(
                    new Intent(service).setAction(NetGuardProbeService.REVOKE_WITH_BAD_SIGNATURE)));
            awaitRelayState("The corrupt replacement signature must be rejected",
                    () -> NetGuardProbeService.relayPolicyUpdateRejected);
            assertFalse("Rejected policy must clear the active lease state", NetGuardProbeService.relayLeaseStarted);
            assertRelayDenied(peer, "NETGUARD-POLICY-REJECTED".getBytes(StandardCharsets.US_ASCII), "VPN_NOT_READY");
            getInstrumentation().runOnMainSync(() -> activity.startService(
                    new Intent(service).setAction(NetGuardProbeService.REVOKE_RELAY)));
            awaitRelayState("The relay must accept a valid replacement policy", () -> NetGuardProbeService.relayRevoked);
            assertRelayDenied(peer, "NETGUARD-POLICY-RECOVERED-NO-LEASE");
            startLeases(activity, service, sender, peer);
            assertReply(peer, "NETGUARD-LEASE-PEER", "NETGUARD-PEER-RETURN");

            ConnectivityManager connectivity = activity.getSystemService(ConnectivityManager.class);
            awaitRelayState("Wi-Fi must be present before the upstream-loss test", () -> hasWifi(connectivity));
            startLeases(activity, service, sender, peer);
            assertReply(sender, "NETGUARD-LEASE", "NETGUARD-LEASE-RETURN");
            assertReply(peer, "NETGUARD-LEASE-PEER", "NETGUARD-PEER-RETURN");
            int arrivalsBeforeRestore;
            try {
                runShell(ui, "cmd wifi set-wifi-enabled disabled");
                awaitRelayState("Wi-Fi must disappear and an active lease must be revoked before expiry",
                        () -> !hasWifi(connectivity) && NetGuardProbeService.relayUpstreamLeaseRevoked);
                arrivalsBeforeRestore = NetGuardProbeService.relayUpstreamArrivals;
            } finally {
                runShell(ui, "cmd wifi set-wifi-enabled enabled");
            }
            awaitRelayState("Wi-Fi must return and the relay must observe an upstream arrival",
                    () -> hasWifi(connectivity) && NetGuardProbeService.relayUpstreamArrivals > arrivalsBeforeRestore);
            assertRelayDenied(sender, "NETGUARD-UPSTREAM-REVOKED");
            assertRelayDenied(peer, "NETGUARD-UPSTREAM-REVOKED-PEER");
            assertRelayDenied(peer, "NETGUARD-UPSTREAM-ARRIVAL-REVOKED");
        }
    }

    private static boolean hasWifi(ConnectivityManager connectivity) {
        for (Network network : connectivity.getAllNetworks()) {
            NetworkCapabilities capabilities = connectivity.getNetworkCapabilities(network);
            if (capabilities != null && capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                    && !capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return true;
        }
        return false;
    }

    private void startLeases(DeepSentinelActivity activity, Intent service, DatagramSocket sender,
            DatagramSocket peer) {
        getInstrumentation().runOnMainSync(() -> activity.startService(
                new Intent(service).setAction(NetGuardProbeService.START_RELAY_LEASE)
                        .putExtra(NetGuardProbeService.LOCAL_PORT, sender.getLocalPort())
                        .putExtra(NetGuardProbeService.PEER_PORT, peer.getLocalPort())));
        awaitRelayState("The foreground fixture must acquire a temporary lease",
                () -> NetGuardProbeService.relayLeaseStarted);
    }

    private static void runShell(UiAutomation ui, String command) throws Exception {
        ParcelFileDescriptor output = ui.executeShellCommand(command);
        try (InputStream stream = new ParcelFileDescriptor.AutoCloseInputStream(output)) {
            byte[] buffer = new byte[256];
            while (stream.read(buffer) != -1) {
                // Drain stdout so the command finishes before the next action.
            }
        }
    }

    private static void assertIpv6DnsRoundTrip(DatagramSocket client, DatagramSocket observer) throws Exception {
        byte[] question = dnsQuery("fixture", 0x47);
        byte[] response = question.clone();
        response[2] = (byte) 0x81;
        response[3] = (byte) 0x83;
        observer.setSoTimeout(5000);
        byte[] oversized = Arrays.copyOf(response, 513);
        byte[] wrongTransaction = response.clone();
        wrongTransaction[1] = 0x48;
        assertIpv6ReplyDropped(client, observer, question, oversized, "oversized reply",
                () -> NetGuardProbeService.relayOversizedReplyDropped);
        assertIpv6ReplyDropped(client, observer, question, wrongTransaction, "mismatched transaction",
                () -> NetGuardProbeService.relayMismatchedDnsReplyDropped);

        FutureTask<Void> validReply = observeIpv6Dns(observer, question, response);
        assertReply(client, question, response, "IPv6 AAAA query");
        validReply.get(5, TimeUnit.SECONDS);
        byte[] positive = Arrays.copyOf(question, question.length + 28);
        positive[2] = (byte) 0x81;
        positive[3] = (byte) 0x80;
        positive[7] = 1;
        byte[] answer = {(byte) 0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 30, 0, 16,
                0x20, 1, 0x0d, (byte) 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
        System.arraycopy(answer, 0, positive, question.length, answer.length);
        FutureTask<Void> positiveReply = observeIpv6Dns(observer, question, positive);
        assertReply(client, question, positive, "IPv6 positive AAAA response");
        positiveReply.get(5, TimeUnit.SECONDS);
    }

    private void assertIpv4DnsRoundTrip(DeepSentinelActivity activity, Intent service, Network vpn,
            InetAddress target) throws Exception {
        byte[] question = dnsQuery("fixture", 0x46);
        question[question.length - 3] = 1;
        byte[] positive = Arrays.copyOf(question, question.length + 16);
        positive[2] = (byte) 0x81;
        positive[3] = (byte) 0x80;
        positive[7] = 1;
        byte[] answer = {(byte) 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, (byte) 0xc0, 0, 2, 1};
        System.arraycopy(answer, 0, positive, question.length, answer.length);
        try (DatagramSocket dns = new DatagramSocket()) {
            vpn.bindSocket(dns);
            dns.connect(target, NetGuardProbeService.DNS_PORT);
            dns.setSoTimeout(450);
            byte[] tooEarly = question.clone();
            tooEarly[1] = 0x45;
            assertRelayDenied(dns, tooEarly, "DEFAULT_DENY");
            getInstrumentation().runOnMainSync(() -> activity.startService(
                    new Intent(service).setAction(NetGuardProbeService.START_DNS_LEASE)
                            .putExtra(NetGuardProbeService.LOCAL_PORT, dns.getLocalPort())));
            awaitRelayState("The fixture must authorize the exact DNS socket", () -> NetGuardProbeService.dnsLeaseGranted);
            assertReply(dns, question, positive, "IPv4 positive A response");
            awaitRelayState("An idle DNS relay socket must be retired when its lease expires",
                    () -> NetGuardProbeService.relayIdleFlowRetired);
            byte[] expired = question.clone();
            expired[1] = 0x44;
            assertRelayDenied(dns, expired, "DEFAULT_DENY");
        }
    }

    private static void assertIpv6ReplyDropped(DatagramSocket client, DatagramSocket observer,
            byte[] question, byte[] reply, String description, BooleanSupplier dropped) throws Exception {
        FutureTask<Void> observed = observeIpv6Dns(observer, question, reply);
        long deadline = SystemClock.elapsedRealtime() + 5000;
        do {
            client.send(new DatagramPacket(question, question.length));
            SystemClock.sleep(100);
        } while (!observed.isDone() && SystemClock.elapsedRealtime() < deadline);
        observed.get(5, TimeUnit.SECONDS);
        awaitRelayState("The VPN must discard the " + description, dropped);
        try {
            client.receive(new DatagramPacket(new byte[64], 64));
            fail("The VPN wrote a rejected DNS reply to the tunnel: " + description);
        } catch (SocketTimeoutException expected) {
            // The reply was discarded before tunnel reinjection.
        }
    }

    private static FutureTask<Void> observeIpv6Dns(DatagramSocket observer, byte[] question, byte[] response) {
        FutureTask<Void> reply = new FutureTask<>(() -> {
            DatagramPacket probe = new DatagramPacket(new byte[64], 64);
            observer.receive(probe);
            assertTrue(probe.getAddress() instanceof Inet6Address);
            assertTrue(probe.getAddress().isLoopbackAddress());
            assertTrue("Only the approved DNS question may reach the IPv6 observer",
                    Arrays.equals(question, Arrays.copyOf(probe.getData(), probe.getLength())));
            observer.send(new DatagramPacket(response, response.length, probe.getSocketAddress()));
            return null;
        });
        new Thread(reply, "netguard-ipv6-loopback-observer").start();
        return reply;
    }

    private static void assertObserverSawNoRevokedIpv6(DatagramSocket observer) throws Exception {
        observer.setSoTimeout(250);
        long deadline = SystemClock.elapsedRealtime() + 750;
        while (SystemClock.elapsedRealtime() < deadline) {
            DatagramPacket probe = new DatagramPacket(new byte[64], 64);
            try {
                observer.receive(probe);
                assertTrue("Only a delayed authorized query may reach the observer",
                        Arrays.equals(dnsQuery("fixture", 0x47), Arrays.copyOf(probe.getData(), probe.getLength())));
            } catch (SocketTimeoutException expected) {
                // Observe several polling intervals after the client receives a denial.
            }
        }
    }

    private static byte[] dnsQuery(String label, int transactionId) {
        byte[] query = {0x4e, (byte) transactionId, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
                7, 0, 0, 0, 0, 0, 0, 0, 7, 'i', 'n', 'v', 'a', 'l', 'i', 'd', 0, 0, 28, 0, 1};
        System.arraycopy(label.getBytes(StandardCharsets.US_ASCII), 0, query, 13, 7);
        return query;
    }

    private static void awaitRelayState(String message, BooleanSupplier condition) {
        long deadline = SystemClock.elapsedRealtime() + 7000;
        while (!condition.getAsBoolean() && SystemClock.elapsedRealtime() < deadline) {
            SystemClock.sleep(100);
        }
        assertTrue(message, condition.getAsBoolean());
    }

    private static void assertReply(DatagramSocket sender, String marker, String response) throws Exception {
        assertReply(sender, marker.getBytes(StandardCharsets.US_ASCII),
                response.getBytes(StandardCharsets.US_ASCII), marker);
    }

    private static void assertReply(DatagramSocket sender, byte[] probe, byte[] expectedReply, String marker)
            throws Exception {
        DatagramPacket reply = new DatagramPacket(new byte[64], 64);
        long deadline = SystemClock.elapsedRealtime() + 5000;
        do {
            sender.send(new DatagramPacket(probe, probe.length));
            try {
                reply.setLength(reply.getData().length);
                sender.receive(reply);
                if (!Arrays.equals(expectedReply, Arrays.copyOf(reply.getData(), reply.getLength()))) continue;
                assertTrue("Allowed flow must send through a protected socket", NetGuardProbeService.relaySent);
                return;
            } catch (SocketTimeoutException expectedTimeout) {
                // Wait for the emulator's VPN route and protected socket to be usable.
            }
        } while (SystemClock.elapsedRealtime() < deadline);
        fail("The reply must return through the debug VPN to the client for " + marker
                + " (policy " + NetGuardProbeService.lastDecision
                + ", relay " + NetGuardProbeService.relayStage
                + ", lease active " + NetGuardProbeService.relayLeaseStarted
                + ", upstream revoked " + NetGuardProbeService.relayUpstreamLeaseRevoked + ")");
    }

    private static void assertRelayDenied(DatagramSocket sender, String marker) throws Exception {
        assertRelayDenied(sender, marker.getBytes(StandardCharsets.US_ASCII), "DEFAULT_DENY");
    }

    private static void assertRelayDenied(DatagramSocket sender, byte[] probe, String expectedDecision)
            throws Exception {
        NetGuardProbeService.lastDecision = null;
        long deadline = SystemClock.elapsedRealtime() + 5000;
        do {
            sender.send(new DatagramPacket(probe, probe.length));
            SystemClock.sleep(100);
        } while (!expectedDecision.equals(NetGuardProbeService.lastDecision)
                && SystemClock.elapsedRealtime() < deadline);
        assertEquals("The service must deny the fixture packet", expectedDecision, NetGuardProbeService.lastDecision);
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
