package com.bobsome1.watchdawg.sensor;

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
