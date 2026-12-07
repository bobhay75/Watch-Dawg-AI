package com.bobsome1.watchdawg.netguard;

import android.accessibilityservice.AccessibilityServiceInfo;
import android.app.UiAutomation;
import android.os.SystemClock;
import android.view.accessibility.AccessibilityNodeInfo;
import android.view.accessibility.AccessibilityWindowInfo;

import java.util.LinkedHashSet;
import java.util.Set;

/** Drives only the Android consent window for disposable-emulator instrumentation. */
public final class AndroidVpnConsent {
    private static final String VPN_DIALOGS = "com.android.vpndialogs";

    private AndroidVpnConsent() {}

    public static void click(UiAutomation ui, String buttonId) {
        AccessibilityServiceInfo info = ui.getServiceInfo();
        info.flags |= AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS
                | AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS;
        ui.setServiceInfo(info);
        Set<String> windowPackages = new LinkedHashSet<>();
        long deadline = SystemClock.elapsedRealtime() + 15_000;
        while (SystemClock.elapsedRealtime() < deadline) {
            if (clickIfConsent(ui.getRootInActiveWindow(), buttonId, windowPackages)) return;
            for (AccessibilityWindowInfo window : ui.getWindows()) {
                if (window.isActive() || window.isFocused()) {
                    if (clickIfConsent(window.getRoot(), buttonId, windowPackages)) return;
                }
            }
            SystemClock.sleep(100);
        }
        throw new AssertionError("Android VPN consent did not expose " + buttonId + ". Focused packages: "
                + windowPackages);
    }

    private static boolean clickIfConsent(AccessibilityNodeInfo root, String buttonId, Set<String> packages) {
        if (root == null || root.getPackageName() == null) return false;
        packages.add(root.getPackageName().toString());
        if (!VPN_DIALOGS.contentEquals(root.getPackageName())) return false;
        for (AccessibilityNodeInfo button : root.findAccessibilityNodeInfosByViewId(buttonId)) {
            if (button.isEnabled() && button.isVisibleToUser()
                    && button.performAction(AccessibilityNodeInfo.ACTION_CLICK)) return true;
        }
        return false;
    }
}
