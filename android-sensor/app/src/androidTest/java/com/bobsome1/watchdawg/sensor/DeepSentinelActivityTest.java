package com.bobsome1.watchdawg.sensor;

import android.Manifest;
import android.app.Activity;
import android.content.Context;
import android.content.pm.PackageInfo;
import android.os.Process;
import android.test.ActivityInstrumentationTestCase2;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.TextView;

@SuppressWarnings("deprecation")
public final class DeepSentinelActivityTest
        extends ActivityInstrumentationTestCase2<DeepSentinelActivity> {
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
        if (view instanceof TextView && expected.contentEquals(((TextView) view).getText())) {
            return true;
        }
        if (view instanceof ViewGroup) {
            ViewGroup group = (ViewGroup) view;
            for (int index = 0; index < group.getChildCount(); index++) {
                if (hasText(group.getChildAt(index), expected)) {
                    return true;
                }
            }
        }
        return false;
    }
}
