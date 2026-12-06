package com.bobsome1.watchdawg.sensor;

import android.Manifest;
import android.app.Activity;
import android.app.KeyguardManager;
import android.app.UiAutomation;
import android.content.Context;
import android.content.pm.PackageInfo;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.os.SystemClock;
import android.test.ActivityInstrumentationTestCase2;
import android.util.Log;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.view.accessibility.AccessibilityNodeInfo;
import android.widget.TextView;

import java.io.InputStream;
import java.util.function.BooleanSupplier;

@SuppressWarnings("deprecation")
public final class DeepSentinelActivityTest
        extends ActivityInstrumentationTestCase2<DeepSentinelActivity> {
    private static final String CREDENTIAL_TEST_TAG = "SentinelCredentialTest";

    public DeepSentinelActivityTest() {
        super(DeepSentinelActivity.class);
    }

    public void testStartsLockedWithSecureWindow() {
        DeepSentinelActivity activity = getActivity();
        getInstrumentation().runOnMainSync(() -> {
            assertTrue((activity.getWindow().getAttributes().flags
                    & WindowManager.LayoutParams.FLAG_SECURE) != 0);
            View root = activity.getWindow().getDecorView();
            assertTrue(hasText(root, "Unlock with Android screen lock"));
            assertFalse(hasText(root, "Android security posture"));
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
        UiAutomation ui = getInstrumentation().getUiAutomation();
        // A synthetic test PIN on an initially uncredentialed, disposable emulator.
        try {
            Log.i(CREDENTIAL_TEST_TAG, "Configuring disposable emulator credential");
            runShell(ui, "locksettings set-pin 1937");
            assertTrue("Android must configure the fixture credential", keyguard.isDeviceSecure());
            authenticateDashboard(activity, ui);
            Log.i(CREDENTIAL_TEST_TAG, "Checking lock on communications view");
            tapDashboardButton(activity, "Review communication posture");
            awaitDashboardText(activity, "Read SMS permission");
            tapDashboardButton(activity, "Lock dashboard");
            assertFalse(dashboardHasText(activity, "Communication posture"));
            assertTrue(dashboardHasText(activity, "Unlock with Android screen lock"));
            authenticateDashboard(activity, ui);
        } finally {
            Log.i(CREDENTIAL_TEST_TAG, "Removing disposable emulator credential");
            runShell(ui, "locksettings clear --old 1937");
            assertFalse("The fixture credential must be removed", keyguard.isDeviceSecure());
        }
    }

    private void authenticateDashboard(DeepSentinelActivity activity, UiAutomation ui) throws Exception {
        Log.i(CREDENTIAL_TEST_TAG, "Opening Android credential prompt");
        tapDashboardButton(activity, "Unlock with Android screen lock");
        await("Android credential prompt must appear", () -> {
            AccessibilityNodeInfo root = ui.getRootInActiveWindow();
            return root != null && "com.android.settings".contentEquals(root.getPackageName());
        });
        runShell(ui, "input keyevent KEYCODE_1 KEYCODE_9 KEYCODE_3 KEYCODE_7 KEYCODE_ENTER");
        awaitDashboardText(activity, "Android security posture");
        Log.i(CREDENTIAL_TEST_TAG, "Authenticated dashboard reached");
    }

    private void awaitDashboardText(DeepSentinelActivity activity, String text) {
        await("Expected dashboard text: " + text, () -> dashboardHasText(activity, text));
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

    private static void runShell(UiAutomation ui, String command) throws Exception {
        try (InputStream stdout = new ParcelFileDescriptor.AutoCloseInputStream(ui.executeShellCommand(command))) {
            byte[] buffer = new byte[256];
            while (stdout.read(buffer) != -1) {
                // Drain stdout before the next activity action.
            }
        }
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
