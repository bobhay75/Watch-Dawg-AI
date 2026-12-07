package com.bobsome1.watchdawg.sensor;

import com.bobsome1.watchdawg.netguard.AndroidVpnConsent;
import com.bobsome1.watchdawg.netguard.NetGuardUpstreamRoute;
import android.Manifest;
import android.accessibilityservice.AccessibilityServiceInfo;
import android.app.Activity;
import android.app.Instrumentation;
import android.app.KeyguardManager;
import android.app.UiAutomation;
import android.app.admin.DevicePolicyManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.res.Configuration;
import android.content.res.TypedArray;
import android.graphics.Color;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.RouteInfo;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.os.SystemClock;
import android.system.Os;
import android.system.OsConstants;
import android.provider.Settings;
import android.telecom.TelecomManager;
import android.telephony.TelephonyManager;
import android.telephony.SubscriptionInfo;
import android.telephony.SubscriptionManager;
import android.test.ActivityInstrumentationTestCase2;
import android.util.Log;
import android.view.InputDevice;
import android.view.KeyCharacterMap;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.view.accessibility.AccessibilityNodeInfo;
import android.view.accessibility.AccessibilityWindowInfo;
import android.widget.TextView;
import android.widget.EditText;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.io.RandomAccessFile;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.function.BooleanSupplier;

@SuppressWarnings("deprecation")
public final class DeepSentinelActivityTest
        extends ActivityInstrumentationTestCase2<DeepSentinelActivity> {
    private static final String CREDENTIAL_TEST_TAG = "SentinelCredentialTest";
    private static final String FIXTURE_PIN = "1937";

    public DeepSentinelActivityTest() {
        super(DeepSentinelActivity.class);
    }

    public void testUpstreamRouteCaptureDetectsChangedSourceAddress() throws Exception {
        if (Build.VERSION.SDK_INT < 30) return;
        InetAddress peer = InetAddress.getByName("198.51.100.7");
        ConnectivityManager manager = getInstrumentation().getTargetContext()
                .getSystemService(ConnectivityManager.class);
        LinkProperties current = manager.getLinkProperties(manager.getActiveNetwork());
        assertNotNull(current);
        List<LinkAddress> ipv4 = new ArrayList<>();
        for (LinkAddress address : current.getLinkAddresses()) {
            if (address.getAddress().getAddress().length == 4) ipv4.add(address);
        }
        assertFalse("The Android fixture must expose an IPv4 address", ipv4.isEmpty());
        LinkProperties links = new LinkProperties();
        links.setInterfaceName(current.getInterfaceName());
        for (RouteInfo route : current.getRoutes()) links.addRoute(route);
        List<RouteInfo> routes = new ArrayList<>(links.getRoutes());
        links.setLinkAddresses(ipv4);
        NetGuardUpstreamRoute admitted = NetGuardUpstreamRoute.capture(links, peer);
        assertNotNull(admitted);
        links.setLinkAddresses(current.getLinkAddresses());
        assertEquals(admitted, NetGuardUpstreamRoute.capture(links, peer));
        links.setLinkAddresses(Collections.emptyList());
        assertEquals(routes, links.getRoutes());
        assertFalse(admitted.equals(NetGuardUpstreamRoute.capture(links, peer)));
        assertNull(NetGuardUpstreamRoute.capture(new LinkProperties(), peer));
    }

    public void testTunReaderRejectsOversizedFramesAndClearsItsBuffer() throws Exception {
        FileDescriptor reader = new FileDescriptor();
        FileDescriptor sender = new FileDescriptor();
        Os.socketpair(OsConstants.AF_UNIX, OsConstants.SOCK_DGRAM, 0, reader, sender);
        try {
            byte[] oversized = new byte[1282];
            Arrays.fill(oversized, (byte) 1);
            byte[] valid = {2, 3, 4};
            assertEquals(oversized.length, Os.write(sender, oversized, 0, oversized.length));
            AndroidNetGuardTun.INSTANCE.writeFrame(sender, valid, 1280);
            byte[][] retainedForTest = new byte[1][];
            long deadline = SystemClock.elapsedRealtime() + 2000;
            AndroidNetGuardTun.INSTANCE.readFrames(reader, 1280,
                    () -> retainedForTest[0] == null && SystemClock.elapsedRealtime() < deadline,
                    () -> kotlin.Unit.INSTANCE,
                    (frame, length) -> {
                        assertEquals(valid.length, length.intValue());
                        assertTrue(Arrays.equals(valid, Arrays.copyOf(frame, length)));
                        for (int index = length; index < frame.length; index++) assertEquals(0, frame[index]);
                        retainedForTest[0] = frame;
                        return kotlin.Unit.INSTANCE;
                    });
            assertNotNull(retainedForTest[0]);
            for (byte value : retainedForTest[0]) assertEquals(0, value);
        } finally {
            try {
                Os.close(sender);
            } finally {
                Os.close(reader);
            }
        }
    }

    public void testOwnerAppBaselinePersistsTheInstalledSigningIdentity() {
        assertTrue("Use only the disposable Android emulator",
                "ranchu".equals(Build.HARDWARE) || "goldfish".equals(Build.HARDWARE));
        DeepSentinelActivity activity = getActivity();
        String name = activity.getPackageName();
        OwnerAppBaseline store = new OwnerAppBaseline(activity);
        OwnerAppBaseline.Review initial = store.read(name);
        OwnerAppBaseline.Identity identity = initial.getIdentity();
        assertNotNull(identity);
        assertEquals(Process.myUid(), identity.getUid());
        assertFalse(identity.getFingerprints().isEmpty());
        assertTrue(identity.getUniqueUid());
        assertNull(initial.getBaseline());
        try {
            store.save(initial);
            assertEquals(identity.reference(), new OwnerAppBaseline(activity).read(name).getBaseline());
        } finally {
            store.remove(name);
        }
        assertNull(store.read(name).getBaseline());
    }

    public void testExistingDashboardReadsCurrentDeadboltStateOnResume() {
        assertTrue("Use only the disposable Android emulator",
                "ranchu".equals(Build.HARDWARE) || "goldfish".equals(Build.HARDWARE));
        DeepSentinelActivity activity = getActivity();
        android.content.SharedPreferences settings = activity.getPreferences(Activity.MODE_PRIVATE);
        String key = "deep_sentinel_deadbolt_active";
        assertFalse(settings.getBoolean(key, false));
        try {
            assertTrue(settings.edit().putBoolean(key, true).commit());
            getInstrumentation().runOnMainSync(activity::onResume);
            awaitDashboardText(activity, "Deadbolt is active");
            assertFalse(dashboardHasText(activity, "Unlock with Android screen lock"));
        } finally {
            assertTrue(settings.edit().remove(key).commit());
            getInstrumentation().runOnMainSync(activity::onResume);
        }
        awaitDashboardText(activity, "Unlock with Android screen lock");
    }

    public void testSignedPolicyImportRequiresExactCanonicalBytes() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair keys = generator.generateKeyPair();
        NetGuardPolicy policy = new NetGuardPolicy(() -> 100L, 1000L, keys.getPublic(), 2L);
        byte[] canonical = NetGuardPolicy.Companion.signedPayload(2L, java.util.Collections.emptyList());
        String json = new String(canonical, StandardCharsets.UTF_8);
        for (String invalid : new String[] { json + "\n", json.replace("\"rules\":[]", "\"rules\":[],\"extra\":0"),
                json.replace("\"revision\":2", "\"revision\":2,\"revision\":2"),
                json.replace("\"revision\":2", "\"revision\":\"2\"") }) {
            byte[] payload = invalid.getBytes(StandardCharsets.UTF_8);
            assertFalse(policy.installEncodedSignedRules(payload, signPolicyBytes(keys, payload)));
        }
        assertFalse(policy.installEncodedSignedRules(canonical, new byte[] { 1 }));
        assertTrue(policy.installEncodedSignedRules(canonical, signPolicyBytes(keys, canonical)));
        assertFalse(policy.installEncodedSignedRules(canonical, signPolicyBytes(keys, canonical)));

        File checkpoint = File.createTempFile("netguard-policy", ".test", getActivity().getCacheDir());
        try {
            NetGuardPolicy writer = new NetGuardPolicy(() -> 100L, 1000L, keys.getPublic(), 2L);
            NetGuardPolicyStore unavailable = new NetGuardPolicyStore(new File(checkpoint, "unwritable"), writer);
            assertFalse(unavailable.install(canonical, signPolicyBytes(keys, canonical)));
            assertTrue(checkpoint.delete());
            NetGuardPolicyStore store = new NetGuardPolicyStore(checkpoint, writer);
            assertTrue(store.install(canonical, signPolicyBytes(keys, canonical)));
            assertFalse(store.install(canonical, new byte[] { 1 }));
            // Close a partial stream without committing it, as on an interrupted write.
            try (FileOutputStream interrupted = new android.util.AtomicFile(checkpoint).startWrite()) {
                interrupted.write(new byte[] { 1, 2, 3 });
                interrupted.getFD().sync();
            }
            NetGuardPolicy reader = new NetGuardPolicy(() -> 100L, 1000L, keys.getPublic(), 2L);
            assertTrue(new NetGuardPolicyStore(checkpoint, reader).restore());
            NetGuardPolicy freshUpdater = new NetGuardPolicy(() -> 100L, 1000L, keys.getPublic(), 1L);
            byte[] older = NetGuardPolicy.Companion.signedPayload(1L, java.util.Collections.emptyList());
            assertFalse(new NetGuardPolicyStore(checkpoint, freshUpdater).install(older, signPolicyBytes(keys, older)));
            NetGuardPolicy newerFloor = new NetGuardPolicy(() -> 100L, 1000L, keys.getPublic(), 3L);
            assertFalse(new NetGuardPolicyStore(checkpoint, newerFloor).restore());
            try (RandomAccessFile corrupt = new RandomAccessFile(checkpoint, "rw")) {
                long last = corrupt.length() - 1;
                corrupt.seek(last);
                int original = corrupt.readUnsignedByte();
                corrupt.seek(last);
                corrupt.write(original ^ 1);
            }
            NetGuardPolicy tampered = new NetGuardPolicy(() -> 100L, 1000L, keys.getPublic(), 1L);
            NetGuardPolicyStore damaged = new NetGuardPolicyStore(checkpoint, tampered);
            assertFalse(damaged.restore());
            byte[] damagedBytes = java.nio.file.Files.readAllBytes(checkpoint.toPath());
            assertFalse("An invalid stored signature must prevent installing an older policy",
                    damaged.install(older, signPolicyBytes(keys, older)));
            assertTrue(java.util.Arrays.equals(damagedBytes, java.nio.file.Files.readAllBytes(checkpoint.toPath())));

            new android.util.AtomicFile(checkpoint).delete();
            NetGuardPolicyStore missing = new NetGuardPolicyStore(checkpoint,
                    new NetGuardPolicy(() -> 100L, 1000L, keys.getPublic(), 2L));
            assertFalse(missing.restore());
            assertFalse("An independently supplied minimum revision must survive checkpoint deletion",
                    missing.install(older, signPolicyBytes(keys, older)));
            assertTrue("A current policy must be installable with a valid revision floor",
                    missing.install(canonical, signPolicyBytes(keys, canonical)));
        } finally {
            new android.util.AtomicFile(checkpoint).delete();
        }
    }

    private static byte[] signPolicyBytes(KeyPair keys, byte[] payload) throws Exception {
        Signature signer = Signature.getInstance(DeviceIdentity.ALGORITHM);
        signer.initSign(keys.getPrivate());
        signer.update(payload);
        return signer.sign();
    }

    public void testNetGuardSignerPersistsAndRejectsReplacement() throws Exception {
        File isolated = java.nio.file.Files.createTempDirectory(getActivity().getCacheDir().toPath(),
                "netguard-signer-").toFile();
        Context context = new android.content.ContextWrapper(getActivity()) {
            @Override
            public File getNoBackupFilesDir() {
                return isolated;
            }
        };
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair original = generator.generateKeyPair();
            KeyPair replacement = generator.generateKeyPair();
            NetGuardPolicyTrust first = new NetGuardPolicyTrust(context);
            assertNull(first.read());
            first.enroll(new NetGuardPolicyTrust.Enrollment(
                    (java.security.interfaces.ECPublicKey) original.getPublic(), 42L));

            NetGuardPolicyTrust reopened = new NetGuardPolicyTrust(context);
            NetGuardPolicyTrust.Enrollment stored = reopened.read();
            assertNotNull(stored);
            assertEquals(DeviceIdentity.sha256Hex(original.getPublic().getEncoded()), stored.getFingerprint());
            assertEquals(42L, stored.getMinimumRevision());
            assertFalse(stored.getLockedMinimum());
            try {
                reopened.enroll(new NetGuardPolicyTrust.Enrollment(
                        (java.security.interfaces.ECPublicKey) replacement.getPublic(), 1L));
                fail("Enrollment must reject a replacement signer and revision");
            } catch (IllegalStateException expected) {
                assertEquals(stored.getFingerprint(), new NetGuardPolicyTrust(context).read().getFingerprint());
            }

            byte[] older = NetGuardPolicy.Companion.signedPayload(41L, java.util.Collections.emptyList());
            NetGuardAppIdentity app = new NetGuardAppIdentity(10123, "org.example.test", "a".repeat(64));
            NetGuardDestination destination = new NetGuardDestination(4, "192.0.2.1", 17, 5300);
            NetGuardRule allowed = new NetGuardRule(app, destination, false, java.util.Collections.emptySet(), false);
            byte[] current = NetGuardPolicy.Companion.signedPayload(42L, java.util.Collections.singletonList(allowed));
            String fingerprint = stored.getFingerprint();
            assertNull(reopened.stagedRevision());
            byte[] signature = signPolicyBytes(original, current);
            NetGuardPolicyTrust.ReviewedPolicy originalReview = reopened.reviewPolicy(stored, current, signature);
            assertNotNull(originalReview);
            reopened.replaceBeforeImport(stored, new NetGuardPolicyTrust.Enrollment(
                    (java.security.interfaces.ECPublicKey) replacement.getPublic(), 42L));
            NetGuardPolicyTrust.Enrollment corrected = reopened.read();
            assertEquals(DeviceIdentity.sha256Hex(replacement.getPublic().getEncoded()), corrected.getFingerprint());
            assertNull(reopened.importPolicy(originalReview, current, signature));
            reopened.replaceBeforeImport(corrected, stored);
            assertNull(reopened.reviewPolicy(stored, older, signPolicyBytes(original, older)));
            assertNull(reopened.reviewPolicy(stored, current, signPolicyBytes(replacement, current)));
            assertEquals(42L, originalReview.getRevision());
            assertNull(reopened.stagedRevision());
            byte[] altered = NetGuardPolicy.Companion.signedPayload(42L, java.util.Collections.emptyList());
            assertNull(reopened.importPolicy(originalReview, altered, signPolicyBytes(original, altered)));
            byte[] next = NetGuardPolicy.Companion.signedPayload(43L, java.util.Collections.emptyList());
            byte[] nextSignature = signPolicyBytes(original, next);
            NetGuardPolicyTrust.ReviewedPolicy nextReview = reopened.reviewPolicy(stored, next, nextSignature);
            assertNotNull(nextReview);
            assertNull(reopened.importPolicy(originalReview, current, signature, () -> false));
            assertNull(reopened.read().getAcceptedPolicy());
            assertEquals(Long.valueOf(42L), reopened.importPolicy(originalReview, current, signature));
            NetGuardPolicyTrust restored = new NetGuardPolicyTrust(context);
            assertEquals(Long.valueOf(42L), restored.stagedRevision());
            NetGuardIdentitySource installed = new NetGuardIdentitySource() {
                @Override public int getSdkInt() { return 35; }
                @Override public int ownerUid(NetGuardSocketTuple tuple) { return -1; }
                @Override public boolean hasAmbiguousUid(int uid) { return false; }
                @Override public NetGuardAppIdentity identityForUid(int uid) { return app; }
            };
            NetGuardPolicyTrust.VpnPlan plan = restored.reviewVpnPlan(installed).getSecond();
            assertNotNull(plan);
            assertEquals(DeviceIdentity.sha256Hex(current), plan.getPayloadFingerprint());
            NetGuardPolicy loaded = restored.loadReviewedVpnStore(plan, installed).verifiedPolicy();
            assertNotNull(loaded);
            IpPacketParser.Metadata packet = new IpPacketParser.Metadata(4, "192.0.2.4", "192.0.2.1",
                    17, 50001, 5300, false, false, 28, 28, null);
            assertTrue(loaded.decide(packet, app, true, true, true).getAllowed());
            NetGuardAppIdentity otherApp = new NetGuardAppIdentity(10124, "org.example.other", "b".repeat(64));
            assertFalse(loaded.decide(packet, otherApp, true, true, true).getAllowed());
            assertTrue(loaded.authorizeTemporarily(otherApp, destination, 1000L, true, true, true, true, null));
            assertTrue(loaded.decide(packet, otherApp, true, true, true).getAllowed());
            assertFalse(restored.loadStagedPolicy().decide(packet, otherApp, true, true, true).getAllowed());
            try {
                restored.replaceBeforeImport(stored, corrected);
                fail("A staged policy must prevent signer replacement");
            } catch (IllegalStateException expected) {
                assertEquals(fingerprint, restored.read().getFingerprint());
            }
            assertNull(restored.importPolicy(originalReview, current, signature));
            assertNull(restored.importPolicy(nextReview, next, nextSignature));
            NetGuardPolicyTrust.ResetReview staleReset = restored.reviewReset(stored, 44L);
            assertNotNull(staleReset);
            assertNull(restored.reviewReset(stored, 42L));
            File snapshot = new File(isolated, "deep-sentinel-netguard-rules-v1");
            byte[] supersededSnapshot = java.nio.file.Files.readAllBytes(snapshot.toPath());
            byte[] newer = NetGuardPolicy.Companion.signedPayload(43L, java.util.Collections.singletonList(allowed));
            byte[] newerSignature = signPolicyBytes(original, newer);
            assertEquals(Long.valueOf(43L), restored.importPolicy(
                    restored.reviewPolicy(stored, newer, newerSignature), newer, newerSignature));
            assertFalse("A policy staged after recovery review must prevent removal",
                    restored.resetStagedPolicy(staleReset));
            assertEquals(plan.getScope(), restored.reviewVpnPlan(installed).getSecond().getScope());
            assertNull(restored.loadReviewedVpnStore(plan, installed));
            java.nio.file.Files.write(snapshot.toPath(), supersededSnapshot);
            try {
                new NetGuardPolicyTrust(context).stagedRevision();
                fail("A previously valid signed snapshot must not replace the accepted revision");
            } catch (IllegalStateException expected) {
                assertEquals(43L, restored.read().getAcceptedPolicy().getRevision());
                assertNull(restored.reviewReset(stored, 43L));
            }
            File alternate = new File(isolated, "alternate-snapshot");
            NetGuardPolicyStore alternateStore = new NetGuardPolicyStore(alternate,
                    new NetGuardPolicy(android.os.SystemClock::elapsedRealtime, 1000L, original.getPublic(), 42L));
            assertTrue(alternateStore.install(next, nextSignature));
            java.nio.file.Files.write(snapshot.toPath(), java.nio.file.Files.readAllBytes(alternate.toPath()));
            try {
                new NetGuardPolicyTrust(context).stagedRevision();
                fail("A different signed payload at the accepted revision must fail the digest check");
            } catch (IllegalStateException expected) {
                assertEquals(DeviceIdentity.sha256Hex(newer), restored.read().getAcceptedPolicy().getPayloadFingerprint());
            }
            java.nio.file.Files.write(snapshot.toPath(), new byte[] { 1, 2, 3 });
            try {
                restored.stagedRevision();
                fail("A malformed staged policy must report a verification error");
            } catch (IllegalStateException expected) {
                assertTrue(snapshot.exists());
            }
            NetGuardPolicyTrust.ResetReview recovery = restored.reviewReset(stored, 44L);
            assertNotNull(recovery);
            assertTrue(recovery.getIntegrityError());
            assertTrue("Reviewing recovery must leave the snapshot in place", snapshot.exists());
            assertFalse(restored.resetStagedPolicy(recovery, () -> false));
            assertEquals(recovery, restored.reviewReset(restored.read(), recovery.getReplacementMinimum()));
            assertTrue(restored.resetStagedPolicy(recovery));
            NetGuardPolicyTrust recovered = new NetGuardPolicyTrust(context);
            NetGuardPolicyTrust.Enrollment afterReset = recovered.read();
            assertEquals(fingerprint, afterReset.getFingerprint());
            assertEquals(44L, afterReset.getMinimumRevision());
            assertTrue(afterReset.getLockedMinimum());
            assertNull(recovered.stagedRevision());
            try {
                recovered.replaceBeforeImport(afterReset, stored);
                fail("Replacing a signer after recovery must not lower the minimum revision");
            } catch (IllegalStateException expected) {
                assertEquals(44L, recovered.read().getMinimumRevision());
            }
            recovered.replaceBeforeImport(afterReset, new NetGuardPolicyTrust.Enrollment(
                    (java.security.interfaces.ECPublicKey) replacement.getPublic(), 44L));
            NetGuardPolicyTrust.Enrollment rotated = recovered.read();
            assertTrue(rotated.getLockedMinimum());
            assertEquals(DeviceIdentity.sha256Hex(replacement.getPublic().getEncoded()), rotated.getFingerprint());
            recovered.replaceBeforeImport(rotated, afterReset);
            assertNull(recovered.reviewPolicy(afterReset, newer, newerSignature));
            byte[] replacementPolicy = NetGuardPolicy.Companion.signedPayload(44L, java.util.Collections.emptyList());
            byte[] replacementSignature = signPolicyBytes(original, replacementPolicy);
            assertEquals(Long.valueOf(44L), recovered.importPolicy(
                    recovered.reviewPolicy(afterReset, replacementPolicy, replacementSignature),
                    replacementPolicy, replacementSignature));
        } finally {
            File[] files = isolated.listFiles();
            if (files != null) {
                for (File file : files) java.nio.file.Files.deleteIfExists(file.toPath());
            }
            java.nio.file.Files.deleteIfExists(isolated.toPath());
        }
    }

    public void testVpnPreviewHandoffIsSingleUseAndExpires() {
        NetGuardPolicyTrust.VpnPlan staged = new NetGuardPolicyTrust.VpnPlan(
                "a".repeat(64), 1L, 2L, "b".repeat(64),
                new NetGuardTunnelScope(java.util.Collections.singleton("org.example.test"),
                        java.util.Collections.singleton(new NetGuardTunnelRoute("192.0.2.1", 32))),
                java.util.Collections.singleton(new NetGuardTunnelRoute("192.0.2.1", 32)), null);
        NetGuardVpnStartRequest handoff = NetGuardVpnStartRequest.INSTANCE;
        String expired = handoff.offer(staged, android.os.SystemClock.elapsedRealtime());
        assertNull(handoff.take(expired));
        String nonce = handoff.offer(staged, android.os.SystemClock.elapsedRealtime() + 10_000L);
        assertNull(handoff.take("different-request"));
        NetGuardVpnStartRequest.Start udp = handoff.takeStart(nonce);
        assertNotNull(udp);
        assertEquals(staged, udp.getPlan());
        assertFalse(udp.getTcpTest());
        assertNull(handoff.takeStart(nonce));

        long deadline = SystemClock.elapsedRealtime() + 10_000L;
        String discarded = handoff.offer(staged, deadline);
        String tcpNonce = handoff.offer(staged, deadline, true);
        assertNull(handoff.takeStart(discarded));
        NetGuardVpnStartRequest.Start tcp = handoff.takeStart(tcpNonce);
        assertNotNull(tcp);
        assertEquals(staged, tcp.getPlan());
        assertTrue(tcp.getTcpTest());
        assertEquals(deadline, tcp.getDeadline());
        assertNull(handoff.takeStart(tcpNonce));
    }

    public void testStartsLockedWithSecureWindow() {
        DeepSentinelActivity activity = getActivity();
        getInstrumentation().runOnMainSync(() -> {
            assertTrue((activity.getWindow().getAttributes().flags
                    & WindowManager.LayoutParams.FLAG_SECURE) != 0);
            View root = activity.getWindow().getDecorView();
            assertTrue(hasText(root, "Unlock with Android screen lock"));
            assertFalse(hasText(root, "Android security posture"));
            if (Build.VERSION.SDK_INT >= 28) {
                View heading = findText(root, "Deep Sentinel");
                assertNotNull(heading);
                assertTrue(heading.isAccessibilityHeading());
                assertEquals("Deep Sentinel", ((View) heading.getParent()).getAccessibilityPaneTitle());
            }
        });
    }

    public void testDashboardThemeUsesReadableForegroundInDayAndNight() {
        Context target = getInstrumentation().getTargetContext();
        for (int mode : new int[] {Configuration.UI_MODE_NIGHT_NO, Configuration.UI_MODE_NIGHT_YES}) {
            Configuration configuration = new Configuration(target.getResources().getConfiguration());
            configuration.uiMode = (configuration.uiMode & ~Configuration.UI_MODE_NIGHT_MASK) | mode;
            Context themed = target.createConfigurationContext(configuration);
            themed.setTheme(R.style.DeepSentinelTheme);
            TypedArray colors = themed.obtainStyledAttributes(new int[] {
                    android.R.attr.colorBackground, android.R.attr.textColorPrimary
            });
            try {
                assertTrue(colors.hasValue(0));
                assertNotNull(colors.getColorStateList(1));
                int surface = colors.getColor(0, Color.TRANSPARENT);
                int foreground = colors.getColorStateList(1).getDefaultColor();
                assertEquals(255, Color.alpha(surface));
                float alpha = Color.alpha(foreground) / 255f;
                float background = Color.luminance(surface);
                float text = Color.luminance(Color.rgb(
                        Math.round(Color.red(foreground) * alpha + Color.red(surface) * (1 - alpha)),
                        Math.round(Color.green(foreground) * alpha + Color.green(surface) * (1 - alpha)),
                        Math.round(Color.blue(foreground) * alpha + Color.blue(surface) * (1 - alpha))));
                assertEquals("Night mode must use a dark background",
                        mode == Configuration.UI_MODE_NIGHT_YES, background < 0.5f);
                assertTrue("Primary text needs at least 4.5:1 contrast",
                        (Math.max(background, text) + 0.05f) / (Math.min(background, text) + 0.05f) >= 4.5f);
            } finally {
                colors.recycle();
            }
        }
    }

    public void testUnlockControlRejectsOnlyObscuredTouchInItsViewFilter() {
        DeepSentinelActivity activity = getActivity();
        getInstrumentation().runOnMainSync(() -> {
            View button = findText(activity.getWindow().getDecorView(), "Unlock with Android screen lock");
            assertNotNull(button);
            assertTrue(button.getFilterTouchesWhenObscured());
            MotionEvent.PointerProperties finger = new MotionEvent.PointerProperties();
            finger.id = 0;
            finger.toolType = MotionEvent.TOOL_TYPE_FINGER;
            MotionEvent.PointerCoords coordinates = new MotionEvent.PointerCoords();
            coordinates.x = 1;
            coordinates.y = 1;
            long now = SystemClock.uptimeMillis();
            for (int flags : new int[] {0, MotionEvent.FLAG_WINDOW_IS_OBSCURED}) {
                MotionEvent touch = MotionEvent.obtain(now, now, MotionEvent.ACTION_DOWN, 1,
                        new MotionEvent.PointerProperties[] {finger},
                        new MotionEvent.PointerCoords[] {coordinates},
                        0, 0, 1, 1, 0, 0, InputDevice.SOURCE_TOUCHSCREEN, flags);
                try {
                    assertEquals(flags == 0, button.onFilterTouchEventForSecurity(touch));
                } finally {
                    touch.recycle();
                }
            }
        });
    }

    public void testCredentialResultWithoutAnOutstandingPromptKeepsDashboardLocked() {
        DeepSentinelActivity activity = getActivity();
        getInstrumentation().runOnMainSync(() -> {
            activity.onActivityResult(DeepSentinelActivity.CONFIRM_CREDENTIAL, Activity.RESULT_OK, null);
            View root = activity.getWindow().getDecorView();
            assertTrue(hasText(root, "Unlock with Android screen lock"));
            assertFalse(hasText(root, "Android security posture"));
        });
    }

    @DeviceCredentialFixture
    public void testDashboardLockRequiresFreshDeviceCredential() throws Exception {
        assertTrue("Use only the disposable Android emulator",
                "ranchu".equals(Build.HARDWARE) || "goldfish".equals(Build.HARDWARE));
        DeepSentinelActivity activity = getActivity();
        KeyguardManager keyguard = activity.getSystemService(KeyguardManager.class);
        assertFalse("The emulator must have no credential before the test", keyguard.isDeviceSecure());
        Log.i(CREDENTIAL_TEST_TAG, "Connecting Android UI automation");
        UiAutomation ui = getInstrumentation().getUiAutomation(
                UiAutomation.FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES);
        AccessibilityServiceInfo info = ui.getServiceInfo();
        info.flags |= AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS
                | AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS;
        ui.setServiceInfo(info);
        // A synthetic test PIN on an initially uncredentialed, disposable emulator.
        try {
            Log.i(CREDENTIAL_TEST_TAG, "Configuring disposable emulator credential");
            runShell(ui, "locksettings set-pin " + FIXTURE_PIN);
            assertTrue("Android must configure the fixture credential", keyguard.isDeviceSecure());
            authenticateDashboard(activity, ui);
            tapDashboardButton(activity, "Review network activity");
            awaitDashboardText(activity, "These counters cover the Watch-Dawg Android UID.");
            awaitDashboardText(activity, "Cellular signaling and modem traffic · Unsupported");
            int initialSeconds = remainingDashboardSeconds(activity);
            assertTrue("The dashboard must show a countdown within the granted minute",
                    initialSeconds > 0 && initialSeconds <= 60);
            await("The authenticated countdown must advance", () -> {
                int current = remainingDashboardSeconds(activity);
                return current > 0 && current < initialSeconds;
            });
            verifyNetGuardPolicyUi(activity, ui);
            tapDashboardButton(activity, "Return to dashboard");
            verifyAppBaselineUi(activity, ui);
            tapDashboardButton(activity, "Review sensor permissions");
            if (activity.getPackageManager().hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY)) {
                android.hardware.camera2.CameraManager cameras =
                        activity.getSystemService(android.hardware.camera2.CameraManager.class);
                assertNotNull(cameras);
                if (cameras.getCameraIdList().length > 0) {
                    await("Android must report camera availability when the emulator has a visible camera",
                            () -> dashboardHasTextContaining(activity, "Camera availability · Monitoring only"));
                } else {
                    awaitDashboardText(activity, "Camera availability · Unverified · Waiting for Android");
                }
            } else {
                awaitDashboardText(activity, "Camera availability · Unsupported on this device");
            }
            if (activity.getPackageManager().hasSystemFeature(PackageManager.FEATURE_MICROPHONE)) {
                await("Android must report the visible audio configuration count",
                        () -> dashboardHasTextContaining(activity,
                                "Audio recording activity · Monitoring only · Android reports "));
            } else {
                awaitDashboardText(activity, "Audio recording activity · Unsupported on this device");
            }
            awaitDashboardText(activity, "Review Android privacy settings");
            awaitDashboardText(activity, "Android location settings");
            assertTrue(dashboardHasTextContaining(activity, "Location sharing restriction · "));
            assertTrue(dashboardHasText(activity, "Location grant changes are compared when you reopen this review."));
            assertFalse(dashboardHasTextContaining(activity, "Visible grant list changed"));
            if (Build.VERSION.SDK_INT >= 30) verifyLiveLocationSetting(activity, ui);
            verifyLocationGrantChanges(activity, ui);
            tapDashboardButton(activity, "Lock dashboard");
            awaitDashboardText(activity, "Unlock with Android screen lock");
            assertFalse(dashboardHasTextContaining(activity, "Camera availability · "));
            assertFalse(dashboardHasTextContaining(activity, "Audio recording activity · "));
            authenticateDashboard(activity, ui);
            assertFalse(dashboardHasTextContaining(activity, "Camera availability · "));
            assertFalse(dashboardHasTextContaining(activity, "Audio recording activity · "));
            tapDashboardButton(activity, "Review remote-access posture");
            awaitDashboardText(activity, "Android screen protection settings");
            assertTrue(dashboardHasTextContaining(activity, "Presentation displays · Monitoring only"));
            if (Build.VERSION.SDK_INT >= 35) {
                awaitDashboardText(activity, "Watch-Dawg recording visibility · Monitoring only · No visibility reported");
            } else {
                awaitDashboardText(activity, "Watch-Dawg recording visibility · Unsupported on this Android version");
            }
            assertTrue(dashboardHasTextContaining(activity, "Availability does not confirm screen sharing."));
            if (Build.VERSION.SDK_INT >= 33) verifyLiveAccessibilityInventory(activity, ui);
            verifyLiveDebuggingSetting(activity, ui);
            tapDashboardButton(activity, "Return to dashboard");
            Log.i(CREDENTIAL_TEST_TAG, "Checking lock on communications view");
            tapDashboardButton(activity, "Review communication posture");
            awaitDashboardText(activity, "Read SMS permission");
            assertTrue(dashboardHasTextContaining(activity, "Default phone app · "));
            assertTrue(dashboardHasTextContaining(activity, "System phone app · "));
            awaitDashboardText(activity, "Notification listener declarations");
            awaitDashboardText(activity, "Review actual notification access grants in Android Settings.");
            assertTrue("The separate fixture listener must be discovered as a declaration",
                    dashboardHasTextContaining(activity,
                            "com.bobsome1.watchdawg.netguardfixture/.FixtureNotificationListener"));
            assertTrue(activity.getPackageManager().hasSystemFeature(PackageManager.FEATURE_TELEPHONY));
            awaitDashboardText(activity, "Disabled · Allow phone state access to review active SIM counts");
            assertFalse(dashboardHasTextContaining(activity, "visible active subscriptions"));
            runShell(ui, "pm grant " + activity.getPackageName() + " android.permission.READ_PHONE_STATE");
            assertEquals(PackageManager.PERMISSION_GRANTED,
                    activity.checkSelfPermission(Manifest.permission.READ_PHONE_STATE));
            tapDashboardButton(activity, "Return to dashboard");
            tapDashboardButton(activity, "Review communication posture");
            awaitDashboardText(activity, "SIM subscriptions");
            SubscriptionManager subscriptions = activity.getSystemService(SubscriptionManager.class);
            assertNotNull(subscriptions);
            int count = subscriptions.getActiveSubscriptionInfoCount();
            List<SubscriptionInfo> active = subscriptions.getActiveSubscriptionInfoList();
            assertNotNull(active);
            long embedded = active.stream().filter(SubscriptionInfo::isEmbedded).count();
            String expectedCounts = "Monitoring only · " + count + " visible active subscriptions, including "
                    + embedded + " eSIM";
            awaitDashboardText(activity, expectedCounts);
            tapDashboardButton(activity, "Return to dashboard");
            tapDashboardButton(activity, "Review communication posture");
            awaitDashboardText(activity, expectedCounts);
            assertFalse("A stable count must not produce a change observation",
                    dashboardHasTextContaining(activity, "Android reports different counts"));
            tapDashboardButton(activity, "Lock dashboard");
            assertFalse(dashboardHasText(activity, "Communication posture"));
            assertEquals(0, remainingDashboardSeconds(activity));
            assertTrue(dashboardHasText(activity, "Unlock with Android screen lock"));
            authenticateDashboard(activity, ui);
            getInstrumentation().runOnMainSync(() -> activity.startActivity(new Intent(Settings.ACTION_SETTINGS)));
            awaitSettingsFocus(ui);
            assertTrue(dashboardHasText(activity, "Unlock with Android screen lock"));
            assertEquals(0, remainingDashboardSeconds(activity));
            runShell(ui, "input keyevent KEYCODE_BACK");
            await("The paused dashboard must regain focus", () -> dashboardHasFocus(activity));
            authenticateDashboard(activity, ui);

            tapDashboardButton(activity, "Review network activity");
            assertFalse(dashboardHasTextContaining(activity, "Since the last refresh"));
            tapDashboardButton(activity, "Refresh outbound total");
            if (android.net.TrafficStats.getUidTxBytes(Process.myUid()) >= 0) {
                assertTrue(dashboardHasTextContaining(activity, "Since the last refresh"));
                assertTrue(dashboardHasTextContaining(activity, "bytes over"));
            } else {
                assertTrue(dashboardHasTextContaining(activity, "Android did not report a counter"));
            }
            tapDashboardButton(activity, "Review VPN in Android Settings");
            awaitSettingsFocus(ui);
            assertTrue(dashboardHasText(activity, "Unlock with Android screen lock"));
            runShell(ui, "input keyevent KEYCODE_BACK");
            await("The dashboard must regain focus when leaving Settings",
                    () -> dashboardHasFocus(activity));
            assertTrue(dashboardHasText(activity, "Unlock with Android screen lock"));
            assertEquals(0, remainingDashboardSeconds(activity));
            openCredentialPrompt(activity, ui);
            runShell(ui, "input keyevent KEYCODE_BACK");
            ui.waitForIdle(300, 3000);
            if (runShell(ui, "dumpsys window windows | grep mCurrentFocus").contains("BiometricPrompt")) {
                runShell(ui, "input keyevent KEYCODE_BACK");
            }
            await("Dashboard must regain window focus after cancellation",
                    () -> dashboardHasFocus(activity));
            assertTrue(dashboardHasText(activity, "Unlock with Android screen lock"));
            assertFalse(dashboardHasText(activity, "Android security posture"));
            authenticateDashboard(activity, ui);
            List<DeepSentinelEvidence.Record> previous = DeepSentinelEvidence.INSTANCE.history(activity);
            tapDashboardButton(activity, "Record current posture");
            await("BlackBox must save the owner-requested record", () ->
                    !DeepSentinelEvidence.INSTANCE.history(activity).equals(previous));
            List<DeepSentinelEvidence.Record> committed = DeepSentinelEvidence.INSTANCE.history(activity);
            tapDashboardButton(activity, "Engage Deadbolt");
            assertTrue(dashboardHasText(activity, "Deadbolt is active"));
            assertFalse(dashboardHasText(activity, "Review evidence"));
            assertFalse(dashboardHasText(activity, "Export signed evidence"));
            getInstrumentation().runOnMainSync(() -> activity.onActivityResult(
                    DeepSentinelActivity.CONFIRM_CREDENTIAL, Activity.RESULT_OK, null));
            assertTrue(dashboardHasText(activity, "Deadbolt is active"));
            assertEquals(0, remainingDashboardSeconds(activity));
            DeepSentinelActivity recreated = recreateDashboard(activity);
            awaitDashboardText(recreated, "Deadbolt is active");
            assertFalse(dashboardHasText(recreated, "Android security posture"));
            assertEquals(0, remainingDashboardSeconds(recreated));
            authenticateDashboard(recreated, ui);
            assertFalse(dashboardHasText(recreated, "Deadbolt is active"));
            assertEquals("Deadbolt recovery must preserve verified evidence", committed,
                    DeepSentinelEvidence.INSTANCE.history(recreated));
            tapDashboardButton(recreated, "Delete local BlackBox history");
            clickDialogButton(ui, "Cancel");
            assertEquals(committed, DeepSentinelEvidence.INSTANCE.history(recreated));
            tapDashboardButton(recreated, "Delete local BlackBox history");
            clickDialogButton(ui, "Delete history");
            await("Confirmed deletion must clear local BlackBox records",
                    () -> DeepSentinelEvidence.INSTANCE.history(recreated).isEmpty());
            DeepSentinelActivity afterRecovery = recreateDashboard(recreated);
            awaitDashboardText(afterRecovery, "Unlock with Android screen lock");
            assertFalse(dashboardHasText(afterRecovery, "Deadbolt is active"));
            getInstrumentation().runOnMainSync(afterRecovery::finish);
        } finally {
            Log.i(CREDENTIAL_TEST_TAG, "Removing disposable emulator credential");
            runShell(ui, "locksettings clear --old " + FIXTURE_PIN);
            assertFalse("The fixture credential must be removed", keyguard.isDeviceSecure());
        }
    }

    private void verifyLiveAccessibilityInventory(DeepSentinelActivity activity, UiAutomation ui) throws Exception {
        String component = "com.bobsome1.watchdawg.netguardfixture/.FixtureAccessibilityService";
        String services = runShell(ui, "settings get secure enabled_accessibility_services").trim();
        String enabled = runShell(ui, "settings get secure accessibility_enabled").trim();
        assertTrue("The disposable emulator must have no configured accessibility services",
                services.isEmpty() || services.equals("null"));
        assertTrue("Only restore the disposable emulator's known accessibility setting",
                enabled.equals("null") || enabled.equals("0") || enabled.equals("1"));
        assertFalse(dashboardHasTextContaining(activity, "FixtureAccessibilityService"));
        try {
            runShell(ui, "settings put secure enabled_accessibility_services " + component);
            runShell(ui, "settings put secure accessibility_enabled 1");
            await("The enabled fixture must appear without reopening the review",
                    () -> dashboardHasTextContaining(activity, "FixtureAccessibilityService"));
            awaitDashboardText(activity, "Android-reported service changes · 1 added, 0 removed");
        } finally {
            if (services.equals("null")) runShell(ui, "settings delete secure enabled_accessibility_services");
            else runShell(ui, "settings put secure enabled_accessibility_services ''");
            if (enabled.equals("null")) runShell(ui, "settings delete secure accessibility_enabled");
            else runShell(ui, "settings put secure accessibility_enabled " + enabled);
        }
        await("The disabled fixture must disappear without reopening the review",
                () -> !dashboardHasTextContaining(activity, "FixtureAccessibilityService"));
        awaitDashboardText(activity, "Android-reported service changes · 0 added, 1 removed");
    }

    private void verifyLiveDebuggingSetting(DeepSentinelActivity activity, UiAutomation ui) throws Exception {
        String setting = "development_settings_enabled";
        String original = runShell(ui, "settings get global " + setting).trim();
        assertTrue("Expected an Android debugging setting or an absent value",
                original.equals("0") || original.equals("1") || original.equals("null"));
        String first = original.equals("1") ? "1" : "0";
        String replacement = first.equals("1") ? "0" : "1";
        try {
            runShell(ui, "settings put global " + setting + " " + first);
            awaitDashboardText(activity, "Developer options · " + (first.equals("1") ? "Enabled" : "Disabled"));
            runShell(ui, "settings put global " + setting + " " + replacement);
            awaitDashboardText(activity, "Developer options · " + (replacement.equals("1") ? "Enabled" : "Disabled"));
            awaitDashboardText(activity, "Android reported a change to Developer options.");
        } finally {
            if (original.equals("null")) runShell(ui, "settings delete global " + setting);
            else runShell(ui, "settings put global " + setting + " " + original);
        }
    }

    private void verifyNetGuardPolicyUi(DeepSentinelActivity activity, UiAutomation ui) throws Exception {
        File directory = activity.getNoBackupFilesDir();
        File enrollmentFile = new File(directory, "deep-sentinel-netguard-trust-v1");
        File rulesFile = new File(directory, "deep-sentinel-netguard-rules-v1");
        for (File file : new File[] { enrollmentFile, rulesFile }) {
            for (String suffix : new String[] { "", ".bak", ".new" }) {
                assertFalse("Use an emulator without existing NetGuard policy data",
                        new File(file.getPath() + suffix).exists());
            }
        }
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair keys = generator.generateKeyPair();
        NetGuardRule tcpLeaseRule = new NetGuardRule(
                new NetGuardAppIdentity(10999, "org.example.uninstalled", "a".repeat(64)),
                new NetGuardDestination(4, "192.0.2.5", 6, 51884), false,
                java.util.Collections.emptySet(), false, false, true);
        byte[] payload = NetGuardPolicy.Companion.signedPayload(42L, java.util.Collections.singletonList(tcpLeaseRule));
        NetGuardPolicyTrust trust = new NetGuardPolicyTrust(activity);
        try {
            tapDashboardButton(activity, "Review NetGuard policy signer");
            awaitDashboardText(activity, "Review signer enrollment");
            setPolicyField(activity, "P-256 public key in Base64 DER format",
                    java.util.Base64.getEncoder().encodeToString(keys.getPublic().getEncoded()));
            setPolicyField(activity, "Minimum policy revision", "42");
            tapDashboardButton(activity, "Review signer enrollment");
            clickDialogButton(ui, "Cancel");
            assertNull(trust.read());
            tapDashboardButton(activity, "Review signer enrollment");
            clickDialogButton(ui, "Enroll signer");
            awaitDashboardText(activity, "No signed policy staged");
            assertEquals(DeviceIdentity.sha256Hex(keys.getPublic().getEncoded()), trust.read().getFingerprint());

            tapDashboardButton(activity, "Import signed NetGuard rules");
            setPolicyField(activity, "Signed policy JSON", new String(payload, StandardCharsets.UTF_8));
            setPolicyField(activity, "Base64 signature",
                    java.util.Base64.getEncoder().encodeToString(signPolicyBytes(keys, payload)));
            tapDashboardButton(activity, "Review policy import");
            clickDialogButton(ui, "Cancel");
            assertNull(trust.stagedRevision());
            tapDashboardButton(activity, "Review policy import");
            clickDialogButton(ui, "Import policy");
            awaitDashboardText(activity, "Verified staged policy revision 42");
            awaitDashboardText(activity,
                    "VPN scope unavailable · Check Android support, installed app identities and destination rules.");
            assertEquals(Long.valueOf(42L), trust.stagedRevision());
            if (activity.getPackageManager().resolveService(ownerVpnService(activity), 0) != null) {
                verifyOwnerVpnPreview(activity, ui, keys);
            }
            Long previousRevision = trust.stagedRevision();
            awaitDashboardText(activity, "Recover staged VPN policy");
            tapDashboardButton(activity, "Recover staged VPN policy");
            setPolicyField(activity, "New minimum policy revision", "45");
            tapDashboardButton(activity, "Review policy recovery");
            clickDialogButton(ui, "Cancel");
            assertEquals(previousRevision, trust.stagedRevision());
            assertEquals(42L, trust.read().getMinimumRevision());
            tapDashboardButton(activity, "Return to policy signer");
            awaitDashboardText(activity, "Verified staged policy revision " + previousRevision);
            tapDashboardButton(activity, "Return to network activity");
        } finally {
            new android.util.AtomicFile(rulesFile).delete();
            new android.util.AtomicFile(enrollmentFile).delete();
        }
    }

    @DeviceCredentialFixture
    public void testIsolatedOwnerTcpConsentAndFixedExchange() throws Exception {
        verifyIsolatedOwnerTcp(51885, TcpTestOutcome.REPLY);
    }

    @DeviceCredentialFixture
    public void testIsolatedOwnerTcpManualRevocation() throws Exception {
        verifyIsolatedOwnerTcp(51886, TcpTestOutcome.REVOKE);
    }

    @DeviceCredentialFixture
    public void testIsolatedOwnerTcpExpiresWithReplyPending() throws Exception {
        verifyIsolatedOwnerTcp(51888, TcpTestOutcome.EXPIRE);
    }

    private enum TcpTestOutcome { REPLY, REVOKE, EXPIRE }

    private void verifyIsolatedOwnerTcp(int port, TcpTestOutcome outcome) throws Exception {
        DeepSentinelActivity activity = getActivity();
        if (!activity.getPackageName().endsWith(".tcppreview")) return;
        assertTrue("Use only the disposable Android emulator",
                "ranchu".equals(Build.HARDWARE) || "goldfish".equals(Build.HARDWARE));
        KeyguardManager keyguard = activity.getSystemService(KeyguardManager.class);
        assertFalse(keyguard.isDeviceSecure());
        UiAutomation ui = getInstrumentation().getUiAutomation(
                UiAutomation.FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES);
        AccessibilityServiceInfo info = ui.getServiceInfo();
        info.flags |= AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS
                | AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS;
        ui.setServiceInfo(info);
        ConnectivityManager connectivity = activity.getSystemService(ConnectivityManager.class);
        try {
            runShell(ui, "locksettings set-pin " + FIXTURE_PIN);
            assertTrue(keyguard.isDeviceSecure());
            authenticateDashboard(activity, ui);
            tapDashboardButton(activity, "Review network activity");
            tapDashboardButton(activity, "Review NetGuard policy signer");
            awaitDashboardText(activity, "Review signer enrollment");
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair keys = generator.generateKeyPair();
            setPolicyField(activity, "P-256 public key in Base64 DER format",
                    java.util.Base64.getEncoder().encodeToString(keys.getPublic().getEncoded()));
            setPolicyField(activity, "Minimum policy revision", "43");
            tapDashboardButton(activity, "Review signer enrollment");
            clickDialogButton(ui, "Enroll signer");
            awaitDashboardText(activity, "No signed policy staged");

            NetGuardAppIdentity owner = new AndroidNetGuardIdentitySource(
                    connectivity, activity.getPackageManager(), Build.VERSION.SDK_INT).identityForUid(Process.myUid());
            assertNotNull(owner);
            NetGuardRule tcp = new NetGuardRule(owner, new NetGuardDestination(4, "10.0.2.2", 6, port),
                    false, java.util.Collections.emptySet(), false, false, true);
            byte[] payload = NetGuardPolicy.Companion.signedPayload(43L, java.util.Collections.singletonList(tcp));
            tapDashboardButton(activity, "Import signed NetGuard rules");
            setPolicyField(activity, "Signed policy JSON", new String(payload, StandardCharsets.UTF_8));
            setPolicyField(activity, "Base64 signature",
                    java.util.Base64.getEncoder().encodeToString(signPolicyBytes(keys, payload)));
            tapDashboardButton(activity, "Review policy import");
            clickDialogButton(ui, "Import policy");
            awaitDashboardText(activity, "Verified staged policy revision 43");
            assertFalse(dashboardHasText(activity, "Review limited VPN preview"));
            runShell(ui, "cmd appops set --user 0 " + activity.getPackageName() + " ACTIVATE_VPN default");
            assertNotNull(VpnService.prepare(activity));
            tapDashboardButton(activity, "Review limited TCP test");
            clickDialogButton(ui, "Request VPN access");
            AndroidVpnConsent.click(ui, "android:id/button1");
            await("Owner TCP VPN must open", () -> AndroidVpnPosture.read(connectivity) == AndroidVpnPosture.VPN);
            LinkProperties links = connectivity.getLinkProperties(connectivity.getActiveNetwork());
            assertNotNull(links);
            InetAddress peer = InetAddress.getByName("10.0.2.2");
            assertTrue(links.getRoutes().stream().anyMatch(route ->
                    route.getDestination().getPrefixLength() == 32 && route.matches(peer)));
            assertFalse(links.getRoutes().stream().anyMatch(RouteInfo::isDefaultRoute));

            await("The dashboard must regain focus after granting VPN consent",
                    () -> dashboardHasFocus(activity));
            authenticateDashboard(activity, ui);
            tapDashboardButton(activity, "Review network activity");
            awaitDashboardText(activity, "Review TCP test exchange");
            Network activeVpn = connectivity.getActiveNetwork();
            assertNotNull(activeVpn);
            try (Socket unleased = new Socket()) {
                activeVpn.bindSocket(unleased);
                unleased.bind(new InetSocketAddress(InetAddress.getByName("198.18.0.1"), 0));
                try {
                    unleased.connect(new InetSocketAddress(peer, port), 750);
                    fail("The signed TCP peer accepted a connection without a lease");
                } catch (SocketTimeoutException expected) {
                    // The exact route drops the unleased opening.
                }
            }
            tapDashboardButton(activity, "Review TCP test exchange");
            long leaseReviewStarted = SystemClock.elapsedRealtime();
            clickDialogButton(ui, "Send fixed test request");
            if (outcome == TcpTestOutcome.REVOKE) {
                awaitDashboardText(activity, "Revoke VPN test authorization");
                try (Socket observer = new Socket()) {
                    observer.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), 51887), 500);
                    observer.setSoTimeout(1500);
                    assertEquals("The separate observer must receive the request before revocation",
                            '1', observer.getInputStream().read());
                }
                getInstrumentation().runOnMainSync(() -> {
                    View revokeButton = findText(activity.getWindow().getDecorView(), "Revoke VPN test authorization");
                    assertNotNull(revokeButton);
                    assertTrue("The authorization must still be active", revokeButton.isShown());
                    assertTrue("Revoke must leave more than one second before natural expiry",
                            SystemClock.elapsedRealtime() - leaseReviewStarted < 2000);
                    assertTrue(revokeButton.performClick());
                });
            }
            if (outcome == TcpTestOutcome.REPLY) {
                awaitDashboardText(activity, "TCP test reply matched.");
            } else {
                await("The dashboard must report that the test ended without a reply", () ->
                        dashboardHasText(activity, "The TCP test did not complete within its authorization.") ||
                        dashboardHasText(activity, "TCP test reply was incomplete, different, or outside the lease."));
                if (outcome == TcpTestOutcome.EXPIRE) {
                    assertTrue("The held test must remain active until the lease deadline",
                            SystemClock.elapsedRealtime() - leaseReviewStarted >= 3000);
                }
            }
            assertFalse(dashboardHasText(activity, "Review TCP test exchange"));
        } finally {
            Intent stop = new Intent().setClassName(activity, "com.bobsome1.watchdawg.sensor.NetGuardOwnerTcpVpnService")
                    .setAction(NetGuardVpnStartRequest.STOP);
            activity.startService(stop);
            await("Owner TCP VPN must close", () -> AndroidVpnPosture.read(connectivity) == AndroidVpnPosture.NON_VPN);
            if (keyguard.isDeviceSecure()) runShell(ui, "locksettings clear --old " + FIXTURE_PIN);
            File directory = activity.getNoBackupFilesDir();
            for (String name : Arrays.asList("deep-sentinel-netguard-trust-v1", "deep-sentinel-netguard-rules-v1")) {
                new android.util.AtomicFile(new File(directory, name)).delete();
            }
        }
    }

    private Intent ownerVpnService(DeepSentinelActivity activity) {
        return new Intent().setClassName(activity,
                "com.bobsome1.watchdawg.sensor.NetGuardOwnerVpnService");
    }

    private void verifyOwnerVpnPreview(DeepSentinelActivity activity, UiAutomation ui, KeyPair keys)
            throws Exception {
        ConnectivityManager connectivity = activity.getSystemService(ConnectivityManager.class);
        assertEquals(AndroidVpnPosture.NON_VPN, AndroidVpnPosture.read(connectivity));
        NetGuardAppIdentity owner = new AndroidNetGuardIdentitySource(
                connectivity, activity.getPackageManager(), Build.VERSION.SDK_INT).identityForUid(Process.myUid());
        assertNotNull("The package manager must verify the installed Watch-Dawg signer", owner);
        NetGuardRule rule = new NetGuardRule(owner,
                new NetGuardDestination(4, "10.0.2.2", 17, 51883), true, java.util.Collections.emptySet(), false);
        NetGuardRule dnsRule = new NetGuardRule(owner,
                new NetGuardDestination(4, "10.0.2.2", 17, 53), true,
                java.util.Collections.singleton("fixture.invalid"), false);
        NetGuardRule unrelatedTcpRule = new NetGuardRule(owner,
                new NetGuardDestination(4, "192.0.2.5", 6, 51884), false,
                java.util.Collections.emptySet(), false, false, true);
        NetGuardRule ipv6DnsRule = new NetGuardRule(owner,
                new NetGuardDestination(6, "2001:db8::5", 17, 53), true,
                java.util.Collections.singleton("fixture.invalid"), false);
        byte[] payload = NetGuardPolicy.Companion.signedPayload(
                43L, Arrays.asList(rule, dnsRule, ipv6DnsRule, unrelatedTcpRule));
        tapDashboardButton(activity, "Import signed NetGuard rules");
        setPolicyField(activity, "Signed policy JSON", new String(payload, StandardCharsets.UTF_8));
        setPolicyField(activity, "Base64 signature",
                java.util.Base64.getEncoder().encodeToString(signPolicyBytes(keys, payload)));
        tapDashboardButton(activity, "Review policy import");
        clickDialogButton(ui, "Import policy");
        awaitDashboardText(activity, "Verified staged policy revision 43");
        assertTrue(dashboardHasText(activity, "Signed policy scope · Apps 1 · Destination addresses 3"));
        assertTrue(dashboardHasText(activity, "Available preview routes · 2 destination addresses with UDP rules."));
        runShell(ui, "cmd appops set --user 0 " + activity.getPackageName() + " ACTIVATE_VPN default");
        assertNotNull("The disposable emulator must require platform consent", VpnService.prepare(activity));
        try {
            tapDashboardButton(activity, "Review limited VPN preview");
            await("The consent review must display only supported signed routes", () -> {
                AccessibilityNodeInfo root = ui.getRootInActiveWindow();
                return root != null
                        && !root.findAccessibilityNodeInfosByText("Signed UDP destinations in revision 43").isEmpty()
                        && !root.findAccessibilityNodeInfosByText("10.0.2.2/32").isEmpty()
                        && root.findAccessibilityNodeInfosByText("192.0.2.5").isEmpty();
            });
            clickDialogButton(ui, "Request VPN access");
            AndroidVpnConsent.click(ui, "android:id/button2");
            await("The dashboard must regain focus after refusing VPN consent", () -> dashboardHasFocus(activity));
            assertEquals(AndroidVpnPosture.NON_VPN, AndroidVpnPosture.read(connectivity));
            authenticateDashboard(activity, ui);
            openVpnPolicyScreen(activity);
            Network pinnedWifi = connectivity.getActiveNetwork();
            assertNotNull("The emulator must have an upstream before preview startup", pinnedWifi);
            assertTrue("The preview fixture begins with Wi-Fi as the Android default",
                    isPhysicalWifi(connectivity, pinnedWifi));
            tapDashboardButton(activity, "Review limited VPN preview");
            clickDialogButton(ui, "Request VPN access");
            AndroidVpnConsent.click(ui, "android:id/button1");
            await("Android must activate the owner-authorized preview",
                    () -> AndroidVpnPosture.read(connectivity) == AndroidVpnPosture.VPN);
            Network vpn = connectivity.getActiveNetwork();
            assertNotNull(vpn);
            LinkProperties vpnLinks = connectivity.getLinkProperties(vpn);
            assertNotNull("Android must report the established VPN routes", vpnLinks);
            InetAddress fixtureHost = InetAddress.getByName("10.0.2.2");
            assertTrue("The VPN must install an exact route to the signed fixture destination",
                    vpnLinks.getRoutes().stream().anyMatch(route ->
                            route.getDestination().getPrefixLength() == 32 && route.matches(fixtureHost)));
            InetAddress ipv6Resolver = InetAddress.getByName("2001:db8::5");
            assertTrue("The VPN must install an exact IPv6 route to the signed resolver",
                    vpnLinks.getRoutes().stream().anyMatch(route ->
                            route.getDestination().getPrefixLength() == 128 && route.matches(ipv6Resolver)));
            assertFalse("Neither IP family may have a default route in the split preview",
                    vpnLinks.getRoutes().stream().anyMatch(RouteInfo::isDefaultRoute));
            InetAddress tcpOnlyAddress = InetAddress.getByName("192.0.2.5");
            assertFalse("A TCP-only policy destination must not be routed through the UDP preview",
                    vpnLinks.getRoutes().stream().anyMatch(route -> route.matches(tcpOnlyAddress)));
            verifyOwnerVpnDns(vpn);
            verifyParallelOwnerExchanges(vpn);
            try (DatagramSocket client = new DatagramSocket()) {
                vpn.bindSocket(client);
                client.connect(InetAddress.getByName("10.0.2.2"), 51883);
                client.setSoTimeout(3000);
                byte[] request = new byte[33];
                new java.security.SecureRandom().nextBytes(request);
                request[0] = 0;
                client.send(new DatagramPacket(request, request.length));
                DatagramPacket reply = new DatagramPacket(new byte[64], 64);
                client.receive(reply);
                assertTrue("The independent UDP observer must echo exactly the authorized datagram",
                        Arrays.equals(request, Arrays.copyOf(reply.getData(), reply.getLength())));

                await("The dashboard must regain focus after granting VPN consent",
                        () -> dashboardHasFocus(activity));
                authenticateDashboard(activity, ui);
                tapDashboardButton(activity, "Review network activity");
                awaitDashboardText(activity, "NetGuard VPN preview activity");
                awaitDashboardText(activity, "Other destinations and apps use Android’s normal routing.");
                assertTrue(dashboardHasTextContaining(activity, "UDP datagrams dropped while the preview was busy"));
                NetGuardVpnStartRequest.Traffic beforeDashboardProbe = NetGuardVpnStartRequest.INSTANCE.getTraffic();
                assertTrue("The policy must count the rejected DNS question",
                        beforeDashboardProbe.getPolicyDeniedFrames() >= 1);
                long dashboardProbeBytes = "WATCHDAWG-UDP-1:".getBytes(StandardCharsets.US_ASCII).length + 16L;
                long threshold = beforeDashboardProbe.getForwardedPayloadBytes() + dashboardProbeBytes;
                tapDashboardButton(activity, "Set session upload review threshold");
                Bundle thresholdText = new Bundle();
                thresholdText.putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE,
                        Long.toString(threshold));
                await("The owner must be able to enter an upload review threshold", () -> {
                    AccessibilityNodeInfo root = ui.getRootInActiveWindow();
                    if (root == null) return false;
                    return root.findAccessibilityNodeInfosByViewId("android:id/edit").stream().anyMatch(
                            input -> input.isEditable() &&
                                    input.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, thresholdText));
                });
                clickDialogButton(ui, "Set threshold");
                await("The configured threshold must appear before the next outbound probe",
                        () -> dashboardHasTextContaining(activity, "Session upload review threshold ·"));
                tapDashboardButton(activity, "Send VPN test datagram");
                clickDialogButton(ui, "Send test datagram");
                awaitDashboardText(activity, "VPN test reply matched.");
                await("The forwarded payload must trigger the owner's review",
                        () -> dashboardHasTextContaining(activity, "The preview reached your"));
                NetGuardVpnStartRequest.Traffic beforeDeniedProbe = NetGuardVpnStartRequest.INSTANCE.getTraffic();
                assertTrue(beforeDeniedProbe.getUploadReviewTriggered());
                assertFalse("A traffic threshold alone must not produce a recording correlation",
                        dashboardHasTextContaining(activity, "VPN session has reached your cumulative UDP upload threshold"));
                tapDashboardButton(activity, "Set session upload review threshold");
                clickDialogButton(ui, "Clear threshold");
                await("Clearing the threshold must remove its notice",
                        () -> !dashboardHasTextContaining(activity, "The preview reached your"));
                assertNull(NetGuardVpnStartRequest.INSTANCE.getTraffic().getUploadReviewThreshold());
                assertEquals("The matched dashboard probe must count one forwarded datagram",
                        1L, beforeDeniedProbe.getForwardedDatagrams() - beforeDashboardProbe.getForwardedDatagrams());
                assertEquals("The dashboard counter must count payload bytes without packet headers",
                        dashboardProbeBytes, beforeDeniedProbe.getForwardedPayloadBytes()
                                - beforeDashboardProbe.getForwardedPayloadBytes());
                assertEquals("The matched dashboard probe must count one returned reply",
                        1L, beforeDeniedProbe.getReturnedDatagrams() - beforeDashboardProbe.getReturnedDatagrams());
                tapDashboardButton(activity, "Test a denied VPN port");
                clickDialogButton(ui, "Send test datagram");
                awaitDashboardText(activity, "No denied-port reply received. Check the host observation.");
                NetGuardVpnStartRequest.Traffic traffic = NetGuardVpnStartRequest.INSTANCE.getTraffic();
                assertEquals("The denied-port test must add no upstream sends",
                        beforeDeniedProbe.getForwardedDatagrams(), traffic.getForwardedDatagrams());
                assertTrue("The denied-port test must reach the packet policy",
                        traffic.getPolicyDeniedFrames() > beforeDeniedProbe.getPolicyDeniedFrames());
                assertTrue("The session must include the approved DNS, test client, and dashboard sends",
                        traffic.getForwardedDatagrams() >= 3);
                assertTrue("The session must include the three confirmed replies", traffic.getReturnedDatagrams() >= 3);
                tapDashboardButton(activity, "Review NetGuard policy signer");
                awaitDashboardText(activity, "Tunnel opened · limited UDP preview");
                tapDashboardButton(activity, "Engage Deadbolt");
                awaitDashboardText(activity, "Deadbolt is active");
                byte[] blocked = Arrays.copyOf(request, 34);
                client.send(new DatagramPacket(blocked, blocked.length));
                client.setSoTimeout(600);
                try {
                    client.receive(reply);
                    fail("Deadbolt must prevent the routed datagram from reaching the host");
                } catch (SocketTimeoutException expected) {
                    // The host separately asserts that it received no blocked datagram.
                }
                authenticateDashboard(activity, ui);
                openVpnPolicyScreen(activity);
                verifyOwnerVpnWifiLoss(connectivity, ui, pinnedWifi, client, request);
                tapDashboardButton(activity, "Stop VPN preview");
                await("The stop control must remove the preview tunnel",
                        () -> {
                            NetworkCapabilities capabilities = connectivity.getNetworkCapabilities(vpn);
                            return capabilities == null && NetGuardVpnStartRequest.INSTANCE.getStatus()
                                    == NetGuardVpnStartRequest.Status.CLOSED;
                        });
            }
            verifyLeasedOwnerProbe(activity, ui, connectivity, keys, owner);
        } finally {
            if (NetGuardVpnStartRequest.INSTANCE.getStatus().getTunnelOpened()) {
                getInstrumentation().runOnMainSync(() -> activity.startService(
                        ownerVpnService(activity).setAction(NetGuardVpnStartRequest.STOP)));
            }
            runShell(ui, "cmd appops set --user 0 " + activity.getPackageName() + " ACTIVATE_VPN default");
        }
    }

    private void verifyLeasedOwnerProbe(DeepSentinelActivity activity, UiAutomation ui,
            ConnectivityManager connectivity, KeyPair keys, NetGuardAppIdentity owner) throws Exception {
        await("Android must restore a physical network after the first preview stops",
                () -> AndroidVpnPosture.read(connectivity) == AndroidVpnPosture.NON_VPN);
        tapDashboardButton(activity, "Return to network activity");
        tapDashboardButton(activity, "Review NetGuard policy signer");
        awaitDashboardText(activity, "Disabled · VPN preview tunnel is closed");
        NetGuardRule leased = new NetGuardRule(owner, new NetGuardDestination(4, "10.0.2.2", 17, 51883),
                false, java.util.Collections.emptySet(), false, true);
        byte[] payload = NetGuardPolicy.Companion.signedPayload(44L, java.util.Collections.singletonList(leased));
        tapDashboardButton(activity, "Import signed NetGuard rules");
        setPolicyField(activity, "Signed policy JSON", new String(payload, StandardCharsets.UTF_8));
        setPolicyField(activity, "Base64 signature",
                java.util.Base64.getEncoder().encodeToString(signPolicyBytes(keys, payload)));
        tapDashboardButton(activity, "Review policy import");
        clickDialogButton(ui, "Import policy");
        awaitDashboardText(activity, "Verified staged policy revision 44");
        assertNull("Android consent should remain in effect until the fixture revokes it", VpnService.prepare(activity));
        tapDashboardButton(activity, "Review limited VPN preview");
        clickDialogButton(ui, "Request VPN access");
        await("The owner-authorized leased preview must activate",
                () -> AndroidVpnPosture.read(connectivity) == AndroidVpnPosture.VPN);
        Network vpn = connectivity.getActiveNetwork();
        assertNotNull(vpn);
        try (DatagramSocket unleased = new DatagramSocket()) {
            vpn.bindSocket(unleased);
            unleased.connect(InetAddress.getByName("10.0.2.2"), 51883);
            long denied = NetGuardVpnStartRequest.INSTANCE.getTraffic().getPolicyDeniedFrames();
            assertNoOwnerUdpReply(unleased, new byte[41]);
            await("The unleased test flow must reach the policy and be denied",
                    () -> NetGuardVpnStartRequest.INSTANCE.getTraffic().getPolicyDeniedFrames() > denied);
            tapDashboardButton(activity, "Return to network activity");
            awaitDashboardText(activity, "Authorize one VPN test datagram");
            tapDashboardButton(activity, "Authorize one VPN test datagram");
            clickDialogButton(ui, "Send test datagram");
            awaitDashboardText(activity, "VPN test reply matched.");
            assertEquals("Exactly the authorized socket must have forwarded a datagram",
                    1L, NetGuardVpnStartRequest.INSTANCE.getTraffic().getForwardedDatagrams());
            long denialsBefore = NetGuardVpnStartRequest.INSTANCE.getTraffic().getPolicyDeniedFrames();
            assertNoOwnerUdpReply(unleased, new byte[42]);
            await("The later unleased attempt must reach the policy",
                    () -> NetGuardVpnStartRequest.INSTANCE.getTraffic().getPolicyDeniedFrames() > denialsBefore);
            NetGuardVpnStartRequest.Traffic updated = NetGuardVpnStartRequest.INSTANCE.getTraffic();
            String denialCount = String.format(" · %,d frames denied by policy", updated.getPolicyDeniedFrames());
            await("The open network view must refresh the denial count without a manual reload",
                    () -> dashboardHasTextContaining(activity, denialCount));
            assertEquals("The unleased flow must still be denied after the approved test",
                    1L, updated.getForwardedDatagrams());
        }
        tapDashboardButton(activity, "Authorize one VPN test datagram");
        clickDialogButton(ui, "Send test datagram");
        await("The active lease must show a countdown",
                () -> dashboardHasTextContaining(activity, "VPN test authorization ends in "));
        tapDashboardButton(activity, "Revoke VPN test authorization");
        awaitDashboardText(activity, "VPN test authorization ended.");
        assertFalse(dashboardHasTextContaining(activity, "VPN test authorization ends in "));
        NetGuardVpnStartRequest.Traffic beforeExpiry = NetGuardVpnStartRequest.INSTANCE.getTraffic();
        tapDashboardButton(activity, "Authorize one VPN test datagram");
        clickDialogButton(ui, "Send test datagram");
        awaitDashboardText(activity, "VPN test authorization expired.");
        assertFalse(dashboardHasTextContaining(activity, "VPN test authorization ends in "));
        // The host sends its echo after four seconds. Keep the tunnel open to observe any return.
        SystemClock.sleep(1800);
        assertEquals("The VPN must remain open throughout the late reply check",
                NetGuardVpnStartRequest.Status.OPEN, NetGuardVpnStartRequest.INSTANCE.getStatus());
        assertEquals("The same Android VPN network must stay active", vpn, connectivity.getActiveNetwork());
        NetGuardVpnStartRequest.Traffic afterExpiry = NetGuardVpnStartRequest.INSTANCE.getTraffic();
        assertEquals("The expiry trial must send one datagram",
                beforeExpiry.getForwardedDatagrams() + 1, afterExpiry.getForwardedDatagrams());
        assertEquals("The late echo must not enter the tunnel",
                beforeExpiry.getReturnedDatagrams(), afterExpiry.getReturnedDatagrams());
        tapDashboardButton(activity, "Review NetGuard policy signer");
        awaitDashboardText(activity, "Verified staged policy revision 44");
        tapDashboardButton(activity, "Stop VPN preview");
        await("The leased preview must release its Android VPN",
                () -> connectivity.getNetworkCapabilities(vpn) == null);
    }

    private void verifyParallelOwnerExchanges(Network vpn) throws Exception {
        InetAddress host = InetAddress.getByName("10.0.2.2");
        try (DatagramSocket first = new DatagramSocket(); DatagramSocket second = new DatagramSocket();
                DatagramSocket excess = new DatagramSocket()) {
            for (DatagramSocket client : Arrays.asList(first, second, excess)) {
                vpn.bindSocket(client);
                client.connect(host, 51883);
                client.setSoTimeout(1500);
            }
            byte[] firstPayload = new byte[38];
            byte[] secondPayload = new byte[39];
            byte[] excessPayload = new byte[40];
            java.security.SecureRandom random = new java.security.SecureRandom();
            random.nextBytes(firstPayload);
            random.nextBytes(secondPayload);
            random.nextBytes(excessPayload);
            firstPayload[0] = 0;
            secondPayload[0] = 0;
            excessPayload[0] = 0;
            long busyBefore = NetGuardVpnStartRequest.INSTANCE.getTraffic().getBusyDrops();
            first.send(new DatagramPacket(firstPayload, firstPayload.length));
            second.send(new DatagramPacket(secondPayload, secondPayload.length));
            excess.send(new DatagramPacket(excessPayload, excessPayload.length));
            assertOwnerEcho(first, firstPayload);
            assertOwnerEcho(second, secondPayload);
            await("A third UDP flow while both workers wait must count as a busy drop",
                    () -> NetGuardVpnStartRequest.INSTANCE.getTraffic().getBusyDrops() > busyBefore);
            excess.setSoTimeout(450);
            try {
                excess.receive(new DatagramPacket(new byte[64], 64));
                fail("The preview must drop a datagram over its worker limit");
            } catch (SocketTimeoutException expected) {
                // The independent host also checks that the excess datagram did not leave the tunnel.
            }
        }
    }

    private static void assertOwnerEcho(DatagramSocket socket, byte[] expected) throws Exception {
        DatagramPacket reply = new DatagramPacket(new byte[64], 64);
        socket.receive(reply);
        assertTrue("The independent host releases both replies only after receiving both parallel probes",
                Arrays.equals(expected, Arrays.copyOf(reply.getData(), reply.getLength())));
    }

    private void verifyOwnerVpnWifiLoss(ConnectivityManager connectivity, UiAutomation ui,
            Network pinnedWifi, DatagramSocket client, byte[] request) throws Exception {
        byte[] recovered = Arrays.copyOf(request, 35);
        client.setSoTimeout(3000);
        client.send(new DatagramPacket(recovered, recovered.length));
        DatagramPacket reply = new DatagramPacket(new byte[64], 64);
        client.receive(reply);
        assertTrue("Fresh credential recovery must restore the approved exchange before Wi-Fi loss",
                Arrays.equals(recovered, Arrays.copyOf(reply.getData(), reply.getLength())));
        long outbound = NetGuardVpnStartRequest.INSTANCE.getTraffic().getForwardedDatagrams();
        try {
            runShell(ui, "svc wifi disable");
            await("Android must remove the pinned Wi-Fi network",
                    () -> connectivity.getNetworkCapabilities(pinnedWifi) == null);
            await("The owner preview must keep the tunnel open and report the lost upstream",
                    () -> NetGuardVpnStartRequest.INSTANCE.getStatus()
                            == NetGuardVpnStartRequest.Status.UPSTREAM_UNAVAILABLE);
            assertNoOwnerUdpReply(client, Arrays.copyOf(request, 36));
        } finally {
            runShell(ui, "svc wifi enable");
        }
        long deadline = SystemClock.elapsedRealtime() + 20_000;
        boolean wifiRestored;
        do {
            wifiRestored = Arrays.stream(connectivity.getAllNetworks())
                    .anyMatch(network -> isPhysicalWifi(connectivity, network) && !pinnedWifi.equals(network));
            if (!wifiRestored) SystemClock.sleep(150);
        } while (!wifiRestored && SystemClock.elapsedRealtime() < deadline);
        assertTrue("The emulator must restore Wi-Fi as a new Android network", wifiRestored);
        assertNoOwnerUdpReply(client, Arrays.copyOf(request, 37));
        assertEquals("Neither Wi-Fi loss nor replacement may forward a candidate packet",
                outbound, NetGuardVpnStartRequest.INSTANCE.getTraffic().getForwardedDatagrams());
        assertEquals(NetGuardVpnStartRequest.Status.UPSTREAM_UNAVAILABLE,
                NetGuardVpnStartRequest.INSTANCE.getStatus());
    }

    private static boolean isPhysicalWifi(ConnectivityManager connectivity, Network network) {
        NetworkCapabilities capabilities = connectivity.getNetworkCapabilities(network);
        return capabilities != null && capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                && capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                && capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET);
    }

    private static void assertNoOwnerUdpReply(DatagramSocket client, byte[] payload) throws Exception {
        client.setSoTimeout(600);
        try {
            client.send(new DatagramPacket(payload, payload.length));
            client.receive(new DatagramPacket(new byte[64], 64));
            fail("The unapproved datagram must not produce a VPN reply");
        } catch (SocketTimeoutException | SocketException expected) {
            // The independent host checks for leakage even if the bound client route is unavailable.
        }
    }

    private void verifyOwnerVpnDns(Network vpn) throws Exception {
        byte[] query = {
                0x4e, 0x46, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
                7, 'f', 'i', 'x', 't', 'u', 'r', 'e', 7, 'i', 'n', 'v', 'a', 'l', 'i', 'd', 0,
                0, 1, 0, 1
        };
        try (DatagramSocket dns = new DatagramSocket()) {
            vpn.bindSocket(dns);
            dns.connect(InetAddress.getByName("10.0.2.2"), 53);
            dns.setSoTimeout(3000);
            dns.send(new DatagramPacket(query, query.length));
            DatagramPacket reply = new DatagramPacket(new byte[512], 512);
            dns.receive(reply);
            byte[] returned = Arrays.copyOf(reply.getData(), reply.getLength());
            assertTrue("The owner VPN must return the signed direct DNS answer",
                    NetGuardDnsPolicy.INSTANCE.matchesDirectAddressReply(query, 0, query.length, returned));
            assertTrue(Arrays.equals(new byte[] {(byte) 192, 0, 2, 1},
                    Arrays.copyOfRange(returned, returned.length - 4, returned.length)));

        }

        byte[] denied = query.clone();
        System.arraycopy("blocked".getBytes(StandardCharsets.US_ASCII), 0, denied, 13, 7);
        assertNoOwnerDnsReply(vpn, denied, "DNS name outside the signed policy");
        byte[] mismatch = query.clone();
        mismatch[1] = 0x49;
        assertNoOwnerDnsReply(vpn, mismatch, "DNS response with a different transaction ID");
    }

    private static void assertNoOwnerDnsReply(Network vpn, byte[] query, String reason) throws Exception {
        // Give each check its own flow so another query's worker teardown cannot satisfy it.
        try (DatagramSocket dns = new DatagramSocket()) {
            vpn.bindSocket(dns);
            dns.connect(InetAddress.getByName("10.0.2.2"), 53);
            dns.setSoTimeout(600);
            dns.send(new DatagramPacket(query, query.length));
            try {
                dns.receive(new DatagramPacket(new byte[512], 512));
                fail("The preview must discard: " + reason);
            } catch (SocketTimeoutException expected) {
                // The host independently records which questions crossed the VPN boundary.
            }
        }
    }

    private void openVpnPolicyScreen(DeepSentinelActivity activity) {
        tapDashboardButton(activity, "Review network activity");
        tapDashboardButton(activity, "Review NetGuard policy signer");
        awaitDashboardText(activity, "Verified staged policy revision 43");
    }

    private void setPolicyField(DeepSentinelActivity activity, String hint, String value) {
        getInstrumentation().runOnMainSync(() -> {
            EditText field = findEditTextByHint(activity.getWindow().getDecorView(), hint);
            assertNotNull("Expected policy field " + hint, field);
            field.setText(value);
        });
    }

    private static EditText findEditTextByHint(View view, String hint) {
        if (view instanceof EditText && hint.equals(String.valueOf(((EditText) view).getHint()))) {
            return (EditText) view;
        }
        if (view instanceof ViewGroup) {
            ViewGroup group = (ViewGroup) view;
            for (int index = 0; index < group.getChildCount(); index++) {
                EditText field = findEditTextByHint(group.getChildAt(index), hint);
                if (field != null) return field;
            }
        }
        return null;
    }

    @DeviceCredentialFixture
    public void testStageDeadboltForRestart() throws Exception {
        verifyDeadboltAcrossProcessPhase(true);
    }

    @DeviceCredentialFixture
    public void testRecoverDeadboltAfterRestart() throws Exception {
        verifyDeadboltAcrossProcessPhase(false);
    }

    private void verifyDeadboltAcrossProcessPhase(boolean stage) throws Exception {
        assertTrue("Use only the disposable Android emulator",
                "ranchu".equals(Build.HARDWARE) || "goldfish".equals(Build.HARDWARE));
        KeyguardManager keyguard = getInstrumentation().getTargetContext().getSystemService(KeyguardManager.class);
        assertEquals("The recovery process must reuse the staged Android credential", !stage, keyguard.isDeviceSecure());
        UiAutomation ui = getInstrumentation().getUiAutomation();
        AccessibilityServiceInfo info = ui.getServiceInfo();
        info.flags |= AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS
                | AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS;
        ui.setServiceInfo(info);
        boolean staged = false;
        try {
            if (stage) runShell(ui, "locksettings set-pin " + FIXTURE_PIN);
            assertTrue(keyguard.isDeviceSecure());
            DeepSentinelActivity activity = getActivity();
            awaitDashboardText(activity, stage ? "Unlock with Android screen lock" : "Deadbolt is active");
            assertEquals(0, remainingDashboardSeconds(activity));
            await("The dashboard must have focus before requesting the Android credential",
                    () -> dashboardHasFocus(activity));
            authenticateDashboard(activity, ui);
            if (stage) {
                tapDashboardButton(activity, "Engage Deadbolt");
                awaitDashboardText(activity, "Deadbolt is active");
                staged = true;
            } else {
                assertFalse(dashboardHasText(activity, "Deadbolt is active"));
            }
        } finally {
            if (!staged) {
                runShell(ui, "locksettings clear --old " + FIXTURE_PIN);
                assertFalse(keyguard.isDeviceSecure());
            }
        }
    }

    @DeviceCredentialFixture
    public void testManagedPreviewPoliciesRequireCredentialAndRoundTrip() throws Exception {
        DeepSentinelActivity activity = getActivity();
        assertTrue(activity.getPackageName().endsWith(".managed"));

        assertTrue("Use only the disposable Android emulator",
                "ranchu".equals(Build.HARDWARE) || "goldfish".equals(Build.HARDWARE));
        DevicePolicyManager policies = activity.getSystemService(DevicePolicyManager.class);
        KeyguardManager keyguard = activity.getSystemService(KeyguardManager.class);
        assertTrue(policies.isDeviceOwnerApp(activity.getPackageName()));
        assertFalse(keyguard.isDeviceSecure());
        assertFalse(dashboardHasText(activity, "Review Managed preview policies"));

        UiAutomation ui = getInstrumentation().getUiAutomation();
        AccessibilityServiceInfo info = ui.getServiceInfo();
        info.flags |= AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS
                | AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS;
        ui.setServiceInfo(info);
        try {
            runShell(ui, "locksettings set-pin " + FIXTURE_PIN);
            assertTrue(keyguard.isDeviceSecure());
            authenticateDashboard(activity, ui);
            tapDashboardButton(activity, "Review Managed preview policies");
            TelecomManager telecom = activity.getSystemService(TelecomManager.class);
            TelephonyManager telephony = activity.getSystemService(TelephonyManager.class);
            String systemDialer = telecom.getSystemDialerPackage();
            assertNotNull("The fixture must report its system dialer", systemDialer);
            Runnable verifyDialer = () -> {
                assertEquals(systemDialer, telecom.getSystemDialerPackage());
                assertTrue("Android must still classify the fixture emergency number",
                        telephony.isEmergencyNumber("112"));
            };
            verifyDialer.run();
            verifyManagedPolicy(ui, activity, "camera access", () -> policies.getCameraDisabled(null), verifyDialer);
            verifyManagedPolicy(ui, activity, "screen capture",
                    () -> policies.getScreenCaptureDisabled(null), verifyDialer);
            android.os.UserManager users = activity.getSystemService(android.os.UserManager.class);
            verifyManagedPolicy(ui, activity, "location sharing",
                    () -> users.hasUserRestriction(android.os.UserManager.DISALLOW_SHARE_LOCATION), verifyDialer);
            verifyManagedMicrophonePolicy(ui, activity, policies, verifyDialer);
            tapDashboardButton(activity, "Review another app");
            tapDashboardButton(activity, "Return to Managed policies");
            verifyManagedBackgroundLocationPolicy(ui, activity, policies, verifyDialer);
            tapDashboardButton(activity, "Review another app");
            tapDashboardButton(activity, "Return to Managed policies");
            verifyManagedCameraPermissionPolicy(ui, activity, policies, verifyDialer);
            tapDashboardButton(activity, "Review another app");
            tapDashboardButton(activity, "Return to Managed policies");
            verifyManagedContainment(ui, activity, policies, verifyDialer);
            tapDashboardButton(activity, "Lock dashboard");
            assertFalse(dashboardHasText(activity, "Managed policy preview"));
        } finally {
            runShell(ui, "locksettings clear --old " + FIXTURE_PIN);
            assertFalse(keyguard.isDeviceSecure());
        }
    }

    private void verifyManagedMicrophonePolicy(UiAutomation ui, DeepSentinelActivity activity,
            DevicePolicyManager policies, Runnable verifyDialer) {
        String peer = "com.bobsome1.watchdawg.netguardfixture.competitor";
        String permission = Manifest.permission.RECORD_AUDIO;
        android.content.ComponentName admin = new android.content.ComponentName(activity,
                "com.bobsome1.watchdawg.sensor.DeepSentinelAdminReceiver");
        PackageManager packages = activity.getPackageManager();
        assertEquals(PackageManager.PERMISSION_GRANTED, packages.checkPermission(permission, peer));
        tapDashboardButton(activity, "Review an app’s microphone permission");
        lookUpManagedApp(activity, peer, "Review microphone permission");
        awaitDashboardText(activity, "Android reports permission granted");
        tapDashboardButton(activity, "Deny microphone permission");
        clickDialogButton(ui, "Cancel");
        assertEquals(PackageManager.PERMISSION_GRANTED, packages.checkPermission(permission, peer));
        tapDashboardButton(activity, "Deny microphone permission");
        clickDialogButton(ui, "Confirm");
        awaitDashboardText(activity, "Device-owner denial set");
        assertEquals(PackageManager.PERMISSION_DENIED, packages.checkPermission(permission, peer));
        verifyDialer.run();
        tapDashboardButton(activity, "Clear microphone denial");
        clickDialogButton(ui, "Confirm");
        awaitDashboardText(activity, "Device-owner denial clear");
        assertEquals(DevicePolicyManager.PERMISSION_GRANT_STATE_DEFAULT,
                policies.getPermissionGrantState(admin, peer, permission));
        assertEquals(PackageManager.PERMISSION_DENIED, packages.checkPermission(permission, peer));
        verifyDialer.run();

        String telecomPeer = "com.bobsome1.watchdawg.netguardfixture.telecompeer";
        assertEquals(PackageManager.PERMISSION_GRANTED, packages.checkPermission(permission, telecomPeer));
        tapDashboardButton(activity, "Review another app");
        lookUpManagedApp(activity, telecomPeer, "Review microphone permission");
        awaitDashboardText(activity,
                "Microphone denial is unavailable for this app. Android may report an excluded role or lack role information.");
        assertFalse(dashboardHasText(activity, "Deny microphone permission"));
        assertEquals(DevicePolicyManager.PERMISSION_GRANT_STATE_DEFAULT,
                policies.getPermissionGrantState(admin, telecomPeer, permission));
        assertEquals(PackageManager.PERMISSION_GRANTED, packages.checkPermission(permission, telecomPeer));
    }

    private void verifyManagedBackgroundLocationPolicy(UiAutomation ui, DeepSentinelActivity activity,
            DevicePolicyManager policies, Runnable verifyDialer) throws Exception {
        String peer = "com.bobsome1.watchdawg.netguardfixture.competitor";
        String coarse = Manifest.permission.ACCESS_COARSE_LOCATION;
        String background = Manifest.permission.ACCESS_BACKGROUND_LOCATION;
        android.content.ComponentName admin = new android.content.ComponentName(activity,
                "com.bobsome1.watchdawg.sensor.DeepSentinelAdminReceiver");
        PackageManager packages = activity.getPackageManager();
        try {
            runShell(ui, "pm grant --user 0 " + peer + " " + coarse);
            runShell(ui, "pm grant --user 0 " + peer + " " + background);
            assertEquals(PackageManager.PERMISSION_GRANTED, packages.checkPermission(background, peer));
            ManagedSentinelPolicies managed = new ManagedSentinelPolicies(activity);
            ManagedSentinelPolicies.AppPermissionPolicy reviewed = managed.readAppPermission(peer,
                    ManagedSentinelPolicies.AppPermission.BACKGROUND_LOCATION);
            try {
                managed.setAppPermission(reviewed, true, () -> false);
                fail("An expired authorization must prevent the device-owner permission call");
            } catch (IllegalStateException expected) {
                assertEquals("The owner's authorization expired", expected.getMessage());
            }
            assertEquals(DevicePolicyManager.PERMISSION_GRANT_STATE_DEFAULT,
                    policies.getPermissionGrantState(admin, peer, background));
            assertEquals(PackageManager.PERMISSION_GRANTED, packages.checkPermission(background, peer));
            tapDashboardButton(activity, "Review an app’s background location permission");
            lookUpManagedApp(activity, peer, "Review background location permission");
            awaitDashboardText(activity, "Android reports permission granted");
            tapDashboardButton(activity, "Deny background location permission");
            clickDialogButton(ui, "Confirm");
            awaitDashboardText(activity, "Device-owner denial set");
            assertEquals(PackageManager.PERMISSION_DENIED, packages.checkPermission(background, peer));
            assertEquals(PackageManager.PERMISSION_GRANTED, packages.checkPermission(coarse, peer));
            verifyDialer.run();
            tapDashboardButton(activity, "Clear background location denial");
            clickDialogButton(ui, "Confirm");
            awaitDashboardText(activity, "Device-owner denial clear");
            assertEquals(DevicePolicyManager.PERMISSION_GRANT_STATE_DEFAULT,
                    policies.getPermissionGrantState(admin, peer, background));
            assertEquals(PackageManager.PERMISSION_GRANTED, packages.checkPermission(coarse, peer));
            verifyDialer.run();
        } finally {
            runShell(ui, "pm revoke --user 0 " + peer + " " + coarse);
        }
    }

    private void verifyManagedCameraPermissionPolicy(UiAutomation ui, DeepSentinelActivity activity,
            DevicePolicyManager policies, Runnable verifyDialer) throws Exception {
        String peer = "com.bobsome1.watchdawg.netguardfixture.competitor";
        String permission = Manifest.permission.CAMERA;
        android.content.ComponentName admin = new android.content.ComponentName(activity,
                "com.bobsome1.watchdawg.sensor.DeepSentinelAdminReceiver");
        PackageManager packages = activity.getPackageManager();
        try {
            runShell(ui, "pm grant --user 0 " + peer + " " + permission);
            assertEquals(PackageManager.PERMISSION_GRANTED, packages.checkPermission(permission, peer));
            tapDashboardButton(activity, "Review an app’s camera permission");
            lookUpManagedApp(activity, peer, "Review camera permission");
            awaitDashboardText(activity, "Android reports permission granted");
            tapDashboardButton(activity, "Deny camera permission");
            clickDialogButton(ui, "Confirm");
            awaitDashboardText(activity, "Device-owner denial set");
            assertEquals(PackageManager.PERMISSION_DENIED, packages.checkPermission(permission, peer));
            assertFalse(policies.getCameraDisabled(admin));
            verifyDialer.run();
            tapDashboardButton(activity, "Clear camera denial");
            clickDialogButton(ui, "Confirm");
            awaitDashboardText(activity, "Device-owner denial clear");
            assertEquals(DevicePolicyManager.PERMISSION_GRANT_STATE_DEFAULT,
                    policies.getPermissionGrantState(admin, peer, permission));
            assertEquals(PackageManager.PERMISSION_DENIED, packages.checkPermission(permission, peer));
        } finally {
            runShell(ui, "pm revoke --user 0 " + peer + " " + permission);
        }
    }

    private void verifyManagedContainment(UiAutomation ui, DeepSentinelActivity activity,
            DevicePolicyManager policies, Runnable verifyDialer) throws Exception {
        String peer = "com.bobsome1.watchdawg.netguardfixture.competitor";
        android.content.ComponentName admin = new android.content.ComponentName(activity,
                "com.bobsome1.watchdawg.sensor.DeepSentinelAdminReceiver");
        assertFalse(policies.isPackageSuspended(admin, peer));
        try {
            awaitDashboardText(activity, "Review an app for containment");
            tapDashboardButton(activity, "Review an app for containment");
            lookUpManagedApp(activity, peer, "Review app suspension");
            awaitDashboardText(activity, "Android reports app available");
            tapDashboardButton(activity, "Suspend selected app");
            clickDialogButton(ui, "Cancel");
            assertFalse(policies.isPackageSuspended(admin, peer));
            tapDashboardButton(activity, "Suspend selected app");
            clickDialogButton(ui, "Confirm");
            awaitDashboardText(activity, "Android reports app suspended");
            assertTrue(policies.isPackageSuspended(admin, peer));
            verifyDialer.run();
            tapDashboardButton(activity, "Resume selected app");
            clickDialogButton(ui, "Confirm");
            awaitDashboardText(activity, "Android reports app available");
            assertFalse(policies.isPackageSuspended(admin, peer));
            verifyDialer.run();
            int previousRecords = DeepSentinelEvidence.INSTANCE.history(activity).size();
            tapDashboardButton(activity, "Record containment state");
            await("BlackBox must record the owner-requested observation",
                    () -> DeepSentinelEvidence.INSTANCE.history(activity).size() == previousRecords + 1);
            DeepSentinelEvidence.Record observation = DeepSentinelEvidence.INSTANCE.history(activity).get(previousRecords);
            assertEquals(DeepSentinelEvidence.ContainmentObservation.AVAILABLE, observation.getContainment());
            assertEquals("available", observation.fields().get("managed_containment"));
            assertFalse(observation.fields().containsValue(peer));
        } finally {
            if (policies.isPackageSuspended(admin, peer)) {
                assertEquals(0, policies.setPackagesSuspended(admin, new String[]{peer}, false).length);
            }
        }
    }

    private void lookUpManagedApp(DeepSentinelActivity activity, String peer, String action) {
        getInstrumentation().runOnMainSync(() -> {
            android.widget.EditText field = activity.findViewById(android.R.id.edit);
            assertNotNull(field);
            field.setText(peer);
        });
        tapDashboardButton(activity, action);
    }

    private DeepSentinelActivity recreateDashboard(DeepSentinelActivity activity) {
        Instrumentation instrumentation = getInstrumentation();
        Instrumentation.ActivityMonitor monitor = instrumentation.addMonitor(
                DeepSentinelActivity.class.getName(), null, false);
        try {
            instrumentation.runOnMainSync(activity::recreate);
            Activity replacement = monitor.waitForActivityWithTimeout(7000);
            assertTrue("Android must create a fresh dashboard instance", replacement != null && replacement != activity);
            return (DeepSentinelActivity) replacement;
        } finally {
            instrumentation.removeMonitor(monitor);
        }
    }

    private void verifyAppBaselineUi(DeepSentinelActivity activity, UiAutomation ui) {
        String fixture = "com.bobsome1.watchdawg.netguardfixture";
        tapDashboardButton(activity, "Review app identity");
        getInstrumentation().runOnMainSync(() -> {
            EditText packageName = activity.findViewById(android.R.id.edit);
            assertNotNull(packageName);
            packageName.setText(fixture);
        });
        tapDashboardButton(activity, "Look up app identity");
        awaitDashboardText(activity, "Monitoring only · No baseline saved");
        assertTrue(dashboardHasTextContaining(activity, "Signer SHA-256 · "));
        tapDashboardButton(activity, "Save identity baseline");
        clickDialogButton(ui, "Cancel");
        assertNull(new OwnerAppBaseline(activity).read(fixture).getBaseline());
        tapDashboardButton(activity, "Save identity baseline");
        clickDialogButton(ui, "Confirm");
        awaitDashboardText(activity, "Monitoring only · Matches saved identity");
        tapDashboardButton(activity, "View saved app baselines");
        awaitDashboardText(activity, "Saved app baselines");
        tapDashboardButton(activity, fixture);
        awaitDashboardText(activity, "Monitoring only · Matches saved identity");
        tapDashboardButton(activity, "Remove identity baseline");
        clickDialogButton(ui, "Confirm");
        awaitDashboardText(activity, "Monitoring only · No baseline saved");
        assertFalse(new OwnerAppBaseline(activity).savedPackages().contains(fixture));
        tapDashboardButton(activity, "Return to dashboard");
    }

    private void verifyLiveLocationSetting(DeepSentinelActivity activity, UiAutomation ui) throws Exception {
        android.location.LocationManager manager = activity.getSystemService(android.location.LocationManager.class);
        boolean initial = manager.isLocationEnabled();
        String prefix = "Monitoring only · Android reports location ";
        awaitDashboardText(activity, prefix + (initial ? "enabled" : "disabled"));
        try {
            runShell(ui, "cmd location set-location-enabled " + !initial);
            awaitDashboardText(activity, prefix + (initial ? "disabled" : "enabled"));
        } finally {
            runShell(ui, "cmd location set-location-enabled " + initial);
        }
        awaitDashboardText(activity, prefix + (initial ? "enabled" : "disabled"));
    }

    private void verifyLocationGrantChanges(DeepSentinelActivity activity, UiAutomation ui) throws Exception {
        String fixture = "com.bobsome1.watchdawg.netguardfixture";
        String permission = "android.permission.ACCESS_COARSE_LOCATION";
        PackageManager packages = activity.getPackageManager();
        assertEquals(fixture, packages.getPackageInfo(fixture, 0).packageName);
        assertEquals(PackageManager.PERMISSION_DENIED, packages.checkPermission(permission, fixture));
        try {
            runShell(ui, "pm grant " + fixture + " " + permission);
            assertEquals(PackageManager.PERMISSION_GRANTED, packages.checkPermission(permission, fixture));
            tapDashboardButton(activity, "Return to dashboard");
            tapDashboardButton(activity, "Review sensor permissions");
            await("GeoLock must report that a visible location grant appeared", () -> dashboardHasTextContaining(
                    activity, "Visible grant list changed since the previous review. 1 added, 0 removed."));
        } finally {
            runShell(ui, "pm revoke " + fixture + " " + permission);
            assertEquals(PackageManager.PERMISSION_DENIED, packages.checkPermission(permission, fixture));
        }
        tapDashboardButton(activity, "Return to dashboard");
        tapDashboardButton(activity, "Review sensor permissions");
        await("GeoLock must report that a visible location grant disappeared", () -> dashboardHasTextContaining(
                activity, "Visible grant list changed since the previous review. 0 added, 1 removed."));
    }

    private void verifyManagedPolicy(UiAutomation ui, DeepSentinelActivity activity,
            String control, BooleanSupplier blocked, Runnable verifyDialer) {
        String apply = "Apply restriction for " + control;
        String clear = "Clear restriction for " + control;
        awaitDashboardText(activity, apply);
        assertFalse(blocked.getAsBoolean());
        tapDashboardButton(activity, apply);
        clickDialogButton(ui, "Cancel");
        assertFalse(blocked.getAsBoolean());
        tapDashboardButton(activity, apply);
        clickDialogButton(ui, "Apply restriction");
        awaitDashboardText(activity, clear);
        await("Android must report the applied restriction", blocked);
        verifyDialer.run();
        tapDashboardButton(activity, clear);
        clickDialogButton(ui, "Clear restriction");
        awaitDashboardText(activity, apply);
        await("Android must report the cleared restriction", () -> !blocked.getAsBoolean());
        verifyDialer.run();
    }

    private void clickDialogButton(UiAutomation ui, String label) {
        await("Expected confirmation button: " + label, () -> {
            AccessibilityNodeInfo root = ui.getRootInActiveWindow();
            if (root == null) return false;
            for (AccessibilityNodeInfo node : root.findAccessibilityNodeInfosByText(label)) {
                CharSequence text = node.getText();
                if (text != null && label.equalsIgnoreCase(text.toString())
                        && node.performAction(AccessibilityNodeInfo.ACTION_CLICK)) return true;
            }
            return false;
        });
    }

    private void authenticateDashboard(DeepSentinelActivity activity, UiAutomation ui) throws Exception {
        AccessibilityNodeInfo field = openCredentialPrompt(activity, ui);
        Bundle text = new Bundle();
        text.putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, FIXTURE_PIN);
        if (!field.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, text)) {
            KeyEvent[] digits = KeyCharacterMap.load(KeyCharacterMap.VIRTUAL_KEYBOARD)
                    .getEvents(FIXTURE_PIN.toCharArray());
            assertNotNull("The test PIN must be representable as keyboard input", digits);
            for (KeyEvent digit : digits) {
                assertTrue("Android must receive each credential key", ui.injectInputEvent(digit, true));
            }
        }
        long now = SystemClock.uptimeMillis();
        assertTrue(ui.injectInputEvent(new KeyEvent(now, now, KeyEvent.ACTION_DOWN,
                KeyEvent.KEYCODE_ENTER, 0), true));
        assertTrue(ui.injectInputEvent(new KeyEvent(now, now, KeyEvent.ACTION_UP,
                KeyEvent.KEYCODE_ENTER, 0), true));
        awaitDashboardText(activity, "Android security posture");
        Log.i(CREDENTIAL_TEST_TAG, "Authenticated dashboard reached");
    }

    private static AccessibilityNodeInfo awaitCredentialField(UiAutomation ui) {
        long deadline = SystemClock.elapsedRealtime() + 12000;
        do {
            for (AccessibilityWindowInfo window : ui.getWindows()) {
                if (!window.isFocused()) continue;
                AccessibilityNodeInfo root = window.getRoot();
                if (root == null || !"com.android.systemui".contentEquals(root.getPackageName())) continue;
                for (AccessibilityNodeInfo node
                        : root.findAccessibilityNodeInfosByViewId("com.android.systemui:id/lockPassword")) {
                    if (!node.isPassword() || !node.isEditable() || !node.isVisibleToUser()) continue;
                    if (node.isFocused()) return node;
                    node.performAction(AccessibilityNodeInfo.ACTION_FOCUS);
                }
            }
            SystemClock.sleep(100);
        } while (SystemClock.elapsedRealtime() < deadline);
        throw new AssertionError("Android SystemUI credential field must be focused");
    }

    private AccessibilityNodeInfo openCredentialPrompt(DeepSentinelActivity activity, UiAutomation ui) {
        Log.i(CREDENTIAL_TEST_TAG, "Opening Android credential prompt");
        tapDashboardButton(activity, dashboardHasText(activity, "Deadbolt is active")
                ? "Recover Deadbolt with Android screen lock" : "Unlock with Android screen lock");
        return awaitCredentialField(ui);
    }

    private static void awaitSettingsFocus(UiAutomation ui) {
        await("The dashboard must hand focus to Android Settings", () -> {
            AccessibilityNodeInfo root = ui.getRootInActiveWindow();
            return root != null && "com.android.settings".equals(String.valueOf(root.getPackageName()));
        });
    }

    private boolean dashboardHasFocus(DeepSentinelActivity activity) {
        boolean[] focused = new boolean[1];
        getInstrumentation().runOnMainSync(() -> focused[0] = activity.hasWindowFocus());
        return focused[0];
    }

    private int remainingDashboardSeconds(DeepSentinelActivity activity) {
        String prefix = "Dashboard locks in ";
        int[] seconds = {0};
        getInstrumentation().runOnMainSync(() -> {
            ArrayList<View> matches = new ArrayList<>();
            activity.getWindow().getDecorView().findViewsWithText(matches, prefix, View.FIND_VIEWS_WITH_TEXT);
            for (View match : matches) {
                if (match instanceof TextView) {
                    String value = ((TextView) match).getText().toString();
                    if (value.startsWith(prefix) && value.endsWith("s")) {
                        seconds[0] = Integer.parseInt(value.substring(prefix.length(), value.length() - 1));
                        return;
                    }
                }
            }
        });
        return seconds[0];
    }

    private void awaitDashboardText(DeepSentinelActivity activity, String text) {
        await("Expected dashboard text: " + text, () -> dashboardHasText(activity, text));
    }

    private boolean dashboardHasTextContaining(DeepSentinelActivity activity, String text) {
        boolean[] present = {false};
        getInstrumentation().runOnMainSync(() -> {
            ArrayList<View> matches = new ArrayList<>();
            activity.getWindow().getDecorView().findViewsWithText(matches, text, View.FIND_VIEWS_WITH_TEXT);
            present[0] = !matches.isEmpty();
        });
        return present[0];
    }

    private boolean dashboardHasText(DeepSentinelActivity activity, String text) {
        boolean[] visible = new boolean[1];
        getInstrumentation().runOnMainSync(() ->
                visible[0] = hasText(activity.getWindow().getDecorView(), text));
        return visible[0];
    }

    private void tapDashboardButton(DeepSentinelActivity activity, String label) {
        boolean[] clicked = new boolean[1];
        getInstrumentation().runOnMainSync(() -> {
            View button = findText(activity.getWindow().getDecorView(), label);
            clicked[0] = button != null && button.performClick();
        });
        assertTrue("Expected to click: " + label, clicked[0]);
    }

    private static void await(String message, BooleanSupplier condition) {
        long deadline = SystemClock.elapsedRealtime() + 7000;
        do {
            if (condition.getAsBoolean()) return;
            SystemClock.sleep(100);
        } while (SystemClock.elapsedRealtime() < deadline);
        fail(message);
    }

    private static String runShell(UiAutomation ui, String command) throws Exception {
        StringBuilder output = new StringBuilder();
        try (BufferedReader stdout = new BufferedReader(new InputStreamReader(
                new ParcelFileDescriptor.AutoCloseInputStream(ui.executeShellCommand(command)),
                StandardCharsets.UTF_8))) {
            String line;
            while ((line = stdout.readLine()) != null) {
                output.append(line).append('\n');
            }
        }
        return output.toString();
    }

    public void testPackageIdentityReadsInstalledAppUidAndSigningCertificate() {
        Context app = getInstrumentation().getTargetContext();
        PackageInfo info = app.getPackageManager()
                .getPackagesHoldingPermissions(new String[] {Manifest.permission.INTERNET},
                        SensorPackageIdentity.INSTANCE.flags())
                .stream()
                .filter(candidate -> app.getPackageName().equals(candidate.packageName))
                .findFirst()
                .orElseThrow(() -> new AssertionError("Installed app missing from permission inventory"));
        String identity = SensorPackageIdentity.INSTANCE.describe(info);
        String expected = app.getPackageName() + "\nUID: " + Process.myUid() + "\nSigner SHA-256: ";
        assertTrue(identity.startsWith(expected));
        assertTrue(identity.substring(expected.length()).matches("[0-9a-f]{64}(\\n[0-9a-f]{64})*"));
    }

    private boolean hasText(View view, String expected) {
        return findText(view, expected) != null;
    }

    private View findText(View view, String expected) {
        if (view instanceof TextView && expected.contentEquals(((TextView) view).getText())) {
            return view;
        }
        if (view instanceof ViewGroup) {
            ViewGroup group = (ViewGroup) view;
            for (int index = 0; index < group.getChildCount(); index++) {
                View match = findText(group.getChildAt(index), expected);
                if (match != null) return match;
            }
        }
        return null;
    }
}
