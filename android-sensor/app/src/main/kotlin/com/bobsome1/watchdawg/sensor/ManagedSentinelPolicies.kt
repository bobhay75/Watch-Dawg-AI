package com.bobsome1.watchdawg.sensor

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.os.UserManager

internal class ManagedSentinelPolicies(context: Context) {
    enum class Control(val label: String) {
        CAMERA("Camera access"),
        SCREEN_CAPTURE("Screen capture"),
        LOCATION_SHARING("Location sharing"),
    }

    private val manager = context.getSystemService(DevicePolicyManager::class.java)
    private val app = context.packageName
    private val admin = ComponentName(app, "com.bobsome1.watchdawg.sensor.DeepSentinelAdminReceiver")

    fun isEnrolled(): Boolean = manager.isDeviceOwnerApp(app) && manager.isAdminActive(admin)

    fun read(): Map<Control, Boolean> {
        check(isEnrolled()) { "Android device-owner enrollment is required" }
        return Control.entries.associateWith(::isBlocked)
    }

    fun set(control: Control, blocked: Boolean) {
        check(isEnrolled()) { "Android device-owner enrollment is required" }
        when (control) {
            Control.CAMERA -> manager.setCameraDisabled(admin, blocked)
            Control.SCREEN_CAPTURE -> manager.setScreenCaptureDisabled(admin, blocked)
            Control.LOCATION_SHARING -> {
                if (blocked) manager.addUserRestriction(admin, UserManager.DISALLOW_SHARE_LOCATION)
                else manager.clearUserRestriction(admin, UserManager.DISALLOW_SHARE_LOCATION)
            }
        }
        check(isBlocked(control) == blocked) { "Android did not confirm the requested policy" }
    }

    private fun isBlocked(control: Control): Boolean = when (control) {
        Control.CAMERA -> manager.getCameraDisabled(admin)
        Control.SCREEN_CAPTURE -> manager.getScreenCaptureDisabled(admin)
        Control.LOCATION_SHARING -> manager.getUserRestrictions(admin).getBoolean(UserManager.DISALLOW_SHARE_LOCATION)
    }
}
