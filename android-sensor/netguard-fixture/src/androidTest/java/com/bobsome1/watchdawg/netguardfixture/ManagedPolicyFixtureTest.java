package com.bobsome1.watchdawg.netguardfixture;

import android.Manifest;
import android.annotation.SuppressLint;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.pm.PackageManager;
import android.hardware.camera2.CameraAccessException;
import android.hardware.camera2.CameraDevice;
import android.hardware.camera2.CameraManager;
import android.os.Build;
import android.os.Handler;
import android.os.HandlerThread;
import android.test.ActivityInstrumentationTestCase2;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

@SuppressWarnings("deprecation")
public final class ManagedPolicyFixtureTest extends ActivityInstrumentationTestCase2<FixtureVpnActivity> {
    private enum CameraResult { OPENED, DISABLED, OTHER_FAILURE }

    public ManagedPolicyFixtureTest() {
        super(FixtureVpnActivity.class);
    }

    @Retention(RetentionPolicy.RUNTIME)
    @Target(ElementType.METHOD)
    public @interface RequiresDeviceOwner {}

    @RequiresDeviceOwner
    public void testDeviceOwnerAppliesAndRestoresCameraAndCapturePolicies() throws Exception {
        assertTrue("Use only a disposable Android emulator",
                "ranchu".equals(Build.HARDWARE) || "goldfish".equals(Build.HARDWARE));
        FixtureVpnActivity activity = getActivity();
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
        try {
            policies.setCameraDisabled(admin, true);
            policies.setScreenCaptureDisabled(admin, true);
            assertTrue("Android must report the device-owner camera policy", policies.getCameraDisabled(admin));
            assertTrue("Android must report the device-owner capture policy", policies.getScreenCaptureDisabled(admin));
            assertEquals("Camera access must be denied by policy",
                    CameraResult.DISABLED, checkCameraOpen(cameras, ids[0]));
        } finally {
            try {
                policies.setScreenCaptureDisabled(admin, false);
            } finally {
                policies.setCameraDisabled(admin, false);
            }
        }
        assertFalse("Android must report camera policy cleared", policies.getCameraDisabled(admin));
        assertFalse("Android must report capture policy cleared", policies.getScreenCaptureDisabled(admin));
        assertEquals("Camera access must recover after clearing the policy",
                CameraResult.OPENED, checkCameraOpen(cameras, ids[0]));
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
