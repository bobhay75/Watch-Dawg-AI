package com.bobsome1.watchdawg.netguardfixture;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.os.Build;
import android.test.InstrumentationTestCase;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

@SuppressWarnings("deprecation")
public final class ManagedPolicyFixtureTest extends InstrumentationTestCase {
    @Retention(RetentionPolicy.RUNTIME)
    @Target(ElementType.METHOD)
    public @interface RequiresDeviceOwner {}

    @RequiresDeviceOwner
    public void testDeviceOwnerAppliesAndRestoresCameraAndCapturePolicies() {
        assertTrue("Use only a disposable Android emulator",
                "ranchu".equals(Build.HARDWARE) || "goldfish".equals(Build.HARDWARE));
        Context app = getInstrumentation().getTargetContext();
        DevicePolicyManager policies = app.getSystemService(DevicePolicyManager.class);
        ComponentName admin = new ComponentName(app, FixtureDeviceAdminReceiver.class);
        assertTrue("The fixture must be the device owner", policies.isDeviceOwnerApp(app.getPackageName()));
        assertTrue("The fixture administrator must be active", policies.isAdminActive(admin));
        assertFalse("The fixture must start without camera enforcement", policies.getCameraDisabled(admin));
        assertFalse("The fixture must start without capture enforcement", policies.getScreenCaptureDisabled(admin));
        try {
            policies.setCameraDisabled(admin, true);
            policies.setScreenCaptureDisabled(admin, true);
            assertTrue("Android must report the device-owner camera policy", policies.getCameraDisabled(admin));
            assertTrue("Android must report the device-owner capture policy", policies.getScreenCaptureDisabled(admin));
        } finally {
            try {
                policies.setScreenCaptureDisabled(admin, false);
            } finally {
                policies.setCameraDisabled(admin, false);
            }
        }
        assertFalse("Android must report camera policy cleared", policies.getCameraDisabled(admin));
        assertFalse("Android must report capture policy cleared", policies.getScreenCaptureDisabled(admin));
    }
}
