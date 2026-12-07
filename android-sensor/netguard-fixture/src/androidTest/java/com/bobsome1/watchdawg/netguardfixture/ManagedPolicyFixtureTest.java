package com.bobsome1.watchdawg.netguardfixture;

import android.Manifest;
import android.accessibilityservice.AccessibilityServiceInfo;
import android.annotation.SuppressLint;
import android.app.Activity;
import android.app.UiAutomation;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.pm.PackageManager;
import android.hardware.camera2.CameraAccessException;
import android.hardware.camera2.CameraDevice;
import android.hardware.camera2.CameraManager;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Build;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.SystemClock;
import android.os.UserManager;
import android.test.ActivityInstrumentationTestCase2;
import android.view.accessibility.AccessibilityNodeInfo;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

@SuppressWarnings("deprecation")
public final class ManagedPolicyFixtureTest extends ActivityInstrumentationTestCase2<FixtureCaptureActivity> {
    private static final String ALWAYS_ON_PACKAGE = "com.bobsome1.watchdawg.netguardfixture.managedvpn";
    private static final String CAPTURE_POLICY_DENIAL = "Screen capturing is disabled by device policy";
    private enum CameraResult { OPENED, DISABLED, OTHER_FAILURE }

    public ManagedPolicyFixtureTest() {
        super(FixtureCaptureActivity.class);
    }

    @Retention(RetentionPolicy.RUNTIME)
    @Target(ElementType.METHOD)
    public @interface RequiresDeviceOwner {}

    @RequiresDeviceOwner
    public void testDeviceOwnerDeniesMicrophonePermissionForFixtureApp() {
        assertTrue("Use only a disposable Android emulator",
                "ranchu".equals(Build.HARDWARE) || "goldfish".equals(Build.HARDWARE));
        Context app = getInstrumentation().getTargetContext();
        DevicePolicyManager policies = app.getSystemService(DevicePolicyManager.class);
        ComponentName admin = new ComponentName(app, FixtureDeviceAdminReceiver.class);
        assertTrue("The fixture must be the device owner", policies.isDeviceOwnerApp(app.getPackageName()));
        String peer = "com.bobsome1.watchdawg.netguardfixture.competitor";
        String permission = Manifest.permission.RECORD_AUDIO;
        PackageManager packages = app.getPackageManager();
        assertEquals(DevicePolicyManager.PERMISSION_GRANT_STATE_DEFAULT,
                policies.getPermissionGrantState(admin, peer, permission));
        assertEquals("The fixture must start with a runtime grant", PackageManager.PERMISSION_GRANTED,
                packages.checkPermission(permission, peer));
        try {
            assertTrue(policies.setPermissionGrantState(admin, peer, permission,
                    DevicePolicyManager.PERMISSION_GRANT_STATE_DENIED));
            assertEquals(DevicePolicyManager.PERMISSION_GRANT_STATE_DENIED,
                    policies.getPermissionGrantState(admin, peer, permission));
            assertEquals("The OS must revoke the prior runtime grant", PackageManager.PERMISSION_DENIED,
                    packages.checkPermission(permission, peer));
        } finally {
            assertTrue(policies.setPermissionGrantState(admin, peer, permission,
                    DevicePolicyManager.PERMISSION_GRANT_STATE_DEFAULT));
        }
        assertEquals(DevicePolicyManager.PERMISSION_GRANT_STATE_DEFAULT,
                policies.getPermissionGrantState(admin, peer, permission));
    }

    @RequiresDeviceOwner
    public void testDeviceOwnerAppliesAndRestoresCameraAndCapturePolicies() throws Exception {
        assertTrue("Use only a disposable Android emulator",
                "ranchu".equals(Build.HARDWARE) || "goldfish".equals(Build.HARDWARE));
        FixtureCaptureActivity activity = getActivity();
        getInstrumentation().waitForIdleSync();
        Context app = activity.getApplicationContext();
        DevicePolicyManager policies = app.getSystemService(DevicePolicyManager.class);
        ComponentName admin = new ComponentName(app, FixtureDeviceAdminReceiver.class);
        assertTrue("The fixture must be the device owner", policies.isDeviceOwnerApp(app.getPackageName()));
        assertTrue("The fixture administrator must be active", policies.isAdminActive(admin));
        assertFalse("The fixture must start without camera enforcement", policies.getCameraDisabled(admin));
        assertFalse("The fixture must start without capture enforcement", policies.getScreenCaptureDisabled(admin));
        assertEquals(PackageManager.PERMISSION_GRANTED, app.checkSelfPermission(Manifest.permission.CAMERA));
        CameraManager cameras = app.getSystemService(CameraManager.class);
        String[] ids = cameras.getCameraIdList();
        assertTrue("The emulator must expose a test camera", ids.length > 0);
        assertEquals("The foreground fixture must open its test camera before the policy",
                CameraResult.OPENED, checkCameraOpen(cameras, ids[0]));
        UiAutomation ui = getInstrumentation().getUiAutomation();
        AccessibilityServiceInfo serviceInfo = ui.getServiceInfo();
        serviceInfo.flags |= AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS;
        ui.setServiceInfo(serviceInfo);
        assertCaptureConsent(activity, ui, false);
        try {
            policies.setCameraDisabled(admin, true);
            policies.setScreenCaptureDisabled(admin, true);
            assertTrue("Android must report the device-owner camera policy", policies.getCameraDisabled(admin));
            assertTrue("Android must report the device-owner capture policy", policies.getScreenCaptureDisabled(admin));
            assertCameraPolicyEffect(cameras, ids[0], CameraResult.DISABLED,
                    "Camera access must be denied by policy");
            assertCaptureConsent(activity, ui, true);
        } finally {
            try {
                policies.setScreenCaptureDisabled(admin, false);
            } finally {
                policies.setCameraDisabled(admin, false);
            }
        }
        assertFalse("Android must report camera policy cleared", policies.getCameraDisabled(admin));
        assertFalse("Android must report capture policy cleared", policies.getScreenCaptureDisabled(admin));
        assertCameraPolicyEffect(cameras, ids[0], CameraResult.OPENED,
                "Camera access must recover after clearing the policy");
        assertCaptureConsent(activity, ui, false);
    }

    @RequiresDeviceOwner
    public void testLocationSharingRestrictionRoundTrip() {
        assertTrue("Use only a disposable Android emulator",
                "ranchu".equals(Build.HARDWARE) || "goldfish".equals(Build.HARDWARE));
        Context app = getInstrumentation().getTargetContext();
        DevicePolicyManager policies = app.getSystemService(DevicePolicyManager.class);
        UserManager users = app.getSystemService(UserManager.class);
        ComponentName admin = new ComponentName(app, FixtureDeviceAdminReceiver.class);
        String restriction = UserManager.DISALLOW_SHARE_LOCATION;
        assertTrue(policies.isDeviceOwnerApp(app.getPackageName()));
        assertFalse(policies.getUserRestrictions(admin).getBoolean(restriction));
        assertFalse(users.hasUserRestriction(restriction));
        try {
            policies.addUserRestriction(admin, restriction);
            assertTrue(policies.getUserRestrictions(admin).getBoolean(restriction));
            assertEffectiveRestriction(users, restriction, true);
        } finally {
            policies.clearUserRestriction(admin, restriction);
            assertFalse(policies.getUserRestrictions(admin).getBoolean(restriction));
            assertEffectiveRestriction(users, restriction, false);
        }
    }

    private static void assertEffectiveRestriction(UserManager users, String restriction, boolean expected) {
        long deadline = SystemClock.elapsedRealtime() + 5_000;
        while (users.hasUserRestriction(restriction) != expected && SystemClock.elapsedRealtime() < deadline) {
            SystemClock.sleep(50);
        }
        assertEquals("Android must report the effective user restriction", expected,
                users.hasUserRestriction(restriction));
    }

    @RequiresDeviceOwner
    public void testManagedAlwaysOnVpnBlocksUnroutedTrafficUntilLockdownClears() throws Exception {
        assertTrue("Use only a disposable Android emulator",
                "ranchu".equals(Build.HARDWARE) || "goldfish".equals(Build.HARDWARE));
        Context app = getInstrumentation().getTargetContext();
        DevicePolicyManager policies = app.getSystemService(DevicePolicyManager.class);
        ConnectivityManager connectivity = app.getSystemService(ConnectivityManager.class);
        ComponentName admin = new ComponentName(app, FixtureDeviceAdminReceiver.class);
        assertTrue(policies.isDeviceOwnerApp(app.getPackageName()));
        assertNull("The fixture must start without an always-on VPN", policies.getAlwaysOnVpnPackage(admin));
        FixtureVpnDeviceTest.assertDirectEcho("NETGUARD-MANAGED-BEFORE");
        try {
            policies.setAlwaysOnVpnPackage(admin, ALWAYS_ON_PACKAGE, true, Collections.emptySet());
            assertEquals(ALWAYS_ON_PACKAGE, policies.getAlwaysOnVpnPackage(admin));
            assertTrue("Android must report VPN lockdown enabled", policies.isAlwaysOnVpnLockdownEnabled(admin));
            assertTrue("Android must start the always-on VPN", awaitVpnTransport(connectivity, true));

            byte[] marker = "NETGUARD-MANAGED-ACTIVE".getBytes(StandardCharsets.US_ASCII);
            try (DatagramSocket socket = new DatagramSocket()) {
                socket.connect(InetAddress.getByName(FixtureVpnService.EGRESS_TEST_HOST),
                        FixtureVpnService.EGRESS_TEST_PORT);
                socket.setSoTimeout(800);
                socket.send(new DatagramPacket(marker, marker.length));
                socket.receive(new DatagramPacket(new byte[64], 64));
                fail("Unrouted traffic reached the host during Android lockdown");
            } catch (SocketTimeoutException | SocketException expected) {
                // The host observer independently verifies that this probe never arrived.
            }
        } finally {
            policies.setAlwaysOnVpnPackage(admin, null, false, Collections.emptySet());
        }
        assertNull("Android must clear the always-on VPN package", policies.getAlwaysOnVpnPackage(admin));
        assertFalse("Android must clear VPN lockdown", policies.isAlwaysOnVpnLockdownEnabled(admin));
        assertTrue("Android must remove the fixture VPN", awaitVpnTransport(connectivity, false));
        FixtureVpnDeviceTest.assertDirectEcho("NETGUARD-MANAGED-AFTER");
    }

    private static boolean awaitVpnTransport(ConnectivityManager connectivity, boolean expected) {
        long deadline = SystemClock.elapsedRealtime() + 10000;
        do {
            Network network = connectivity.getActiveNetwork();
            NetworkCapabilities capabilities = connectivity.getNetworkCapabilities(network);
            boolean active = capabilities != null && capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
            if (active == expected) return true;
            SystemClock.sleep(100);
        } while (SystemClock.elapsedRealtime() < deadline);
        return false;
    }

    private void assertCaptureConsent(FixtureCaptureActivity activity, UiAutomation ui, boolean blocked) {
        getInstrumentation().runOnMainSync(activity::requestCaptureConsent);
        String buttonId = blocked ? "android:id/button1" : "android:id/button2";
        String buttonText = blocked ? "OK" : "Cancel";
        long deadline = SystemClock.elapsedRealtime() + 7000;
        boolean dismissed = false;
        do {
            AccessibilityNodeInfo root = ui.getRootInActiveWindow();
            if (root != null && "com.android.systemui".contentEquals(root.getPackageName())
                    && (!blocked || root.findAccessibilityNodeInfosByText(CAPTURE_POLICY_DENIAL).stream()
                            .anyMatch(node -> node.getText() != null && CAPTURE_POLICY_DENIAL.contentEquals(node.getText())))) {
                for (AccessibilityNodeInfo button : root.findAccessibilityNodeInfosByViewId(buttonId)) {
                    if (button.getText() != null && buttonText.equalsIgnoreCase(button.getText().toString())
                            && button.performAction(AccessibilityNodeInfo.ACTION_CLICK)) {
                        dismissed = true;
                        break;
                    }
                }
            }
            if (!dismissed) SystemClock.sleep(100);
        } while (!dismissed && SystemClock.elapsedRealtime() < deadline);
        assertTrue(blocked ? "Android must show the screen-capture policy denial"
                : "Android must offer cancellable screen-sharing consent", dismissed);
        deadline = SystemClock.elapsedRealtime() + 7000;
        while (activity.captureResult == null && SystemClock.elapsedRealtime() < deadline) {
            SystemClock.sleep(100);
        }
        assertEquals("The fixture must never obtain a projection token",
                Integer.valueOf(Activity.RESULT_CANCELED), activity.captureResult);
    }

    private static void assertCameraPolicyEffect(CameraManager cameras, String id, CameraResult expected,
            String message) throws Exception {
        long deadline = SystemClock.elapsedRealtime() + 5000;
        CameraResult actual;
        do {
            actual = checkCameraOpen(cameras, id);
            if (actual == expected || actual == CameraResult.OTHER_FAILURE) break;
            SystemClock.sleep(100);
        } while (SystemClock.elapsedRealtime() < deadline);
        assertEquals(message, expected, actual);
    }

    // Caller verifies the fixture's CAMERA grant. No capture session or output surface is created.
    @SuppressLint("MissingPermission")
    private static CameraResult checkCameraOpen(CameraManager cameras, String id) throws Exception {
        HandlerThread worker = new HandlerThread("managed-fixture-camera");
        worker.start();
        CountDownLatch finished = new CountDownLatch(1);
        AtomicReference<CameraResult> outcome = new AtomicReference<>();
        try {
            cameras.openCamera(id, new CameraDevice.StateCallback() {
                @Override
                public void onOpened(CameraDevice camera) {
                    outcome.set(CameraResult.OPENED);
                    camera.close();
                }

                @Override
                public void onClosed(CameraDevice camera) {
                    finished.countDown();
                }

                @Override
                public void onDisconnected(CameraDevice camera) {
                    outcome.set(CameraResult.OTHER_FAILURE);
                    camera.close();
                    finished.countDown();
                }

                @Override
                public void onError(CameraDevice camera, int error) {
                    outcome.set(error == ERROR_CAMERA_DISABLED ? CameraResult.DISABLED : CameraResult.OTHER_FAILURE);
                    camera.close();
                    finished.countDown();
                }
            }, new Handler(worker.getLooper()));
            assertTrue("Android did not complete the camera operation", finished.await(6, TimeUnit.SECONDS));
            return outcome.get();
        } catch (CameraAccessException denied) {
            if (denied.getReason() == CameraAccessException.CAMERA_DISABLED) return CameraResult.DISABLED;
            throw denied;
        } finally {
            worker.quitSafely();
            worker.join(1000);
        }
    }
}
