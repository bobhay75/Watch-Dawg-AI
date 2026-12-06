package com.bobsome1.watchdawg.sensor

import android.Manifest
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.UserManager
import android.telecom.TelecomManager
import android.view.accessibility.AccessibilityManager

internal class ManagedSentinelPolicies(context: Context) {
    data class MicrophoneTarget(val packageName: String, val uid: Int, val signerFingerprints: List<String>)
    data class MicrophonePolicy(
        val target: MicrophoneTarget,
        val deniedByOwner: Boolean,
        val effectiveGrant: Boolean,
        val denialAvailable: Boolean,
    )

    enum class Control(val label: String) {
        CAMERA("Camera access"),
        SCREEN_CAPTURE("Screen capture"),
        LOCATION_SHARING("Location sharing"),
    }

    private val manager = context.getSystemService(DevicePolicyManager::class.java)
    private val packages = context.packageManager
    private val telecom = context.getSystemService(TelecomManager::class.java)
    private val accessibility = context.getSystemService(AccessibilityManager::class.java)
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

    fun readMicrophone(packageName: String): MicrophonePolicy {
        check(isEnrolled()) { "Android device-owner enrollment is required" }
        val target = resolveMicrophoneTarget(packageName)
        val state = manager.getPermissionGrantState(admin, packageName, Manifest.permission.RECORD_AUDIO)
        check(state == DevicePolicyManager.PERMISSION_GRANT_STATE_DEFAULT ||
            state == DevicePolicyManager.PERMISSION_GRANT_STATE_DENIED) {
            "An existing grant policy requires administrator review"
        }
        return MicrophonePolicy(target, state == DevicePolicyManager.PERMISSION_GRANT_STATE_DENIED,
            packages.checkPermission(Manifest.permission.RECORD_AUDIO, packageName) == PackageManager.PERMISSION_GRANTED,
            runCatching { canDenyMicrophone(packageName) }.getOrDefault(false))
    }

    fun setMicrophone(expected: MicrophonePolicy, denied: Boolean): MicrophonePolicy {
        val current = readMicrophone(expected.target.packageName)
        check(current == expected) { "The selected app or its microphone permission changed" }
        check(!denied || current.denialAvailable) { "This app is excluded from microphone denial or Android could not verify its roles" }
        val desired = if (denied) DevicePolicyManager.PERMISSION_GRANT_STATE_DENIED
            else DevicePolicyManager.PERMISSION_GRANT_STATE_DEFAULT
        check(manager.setPermissionGrantState(admin, current.target.packageName, Manifest.permission.RECORD_AUDIO, desired)) {
            "Android rejected the microphone permission policy"
        }
        return readMicrophone(current.target.packageName).also {
            check(it.target == current.target && it.deniedByOwner == denied && (!denied || !it.effectiveGrant)) {
                "Android did not confirm the requested microphone permission policy"
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun resolveMicrophoneTarget(packageName: String): MicrophoneTarget {
        val info = packages.getPackageInfo(packageName,
            SensorPackageIdentity.flags() or PackageManager.GET_PERMISSIONS)
        val application = checkNotNull(info.applicationInfo)
        check(info.packageName == packageName && packageName != app && info.sharedUserId == null &&
            application.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0 &&
            packages.getPackagesForUid(application.uid)?.toSet() == setOf(packageName) &&
            info.requestedPermissions.orEmpty().contains(Manifest.permission.RECORD_AUDIO)) {
            "Select an eligible non-system app with a dedicated UID and a declared microphone permission"
        }
        val signers = SensorPackageIdentity.currentFingerprints(info)
        check(signers.isNotEmpty()) { "Android did not provide a signing identity" }
        return MicrophoneTarget(packageName, application.uid, signers)
    }

    private fun canDenyMicrophone(packageName: String): Boolean {
        val phones = checkNotNull(telecom) { "Android phone app verification is unavailable" }
        val systemPhone = checkNotNull(phones.systemDialerPackage) { "Android did not identify the system phone app" }
        val defaultPhone = checkNotNull(phones.defaultDialerPackage) { "Android did not identify the default phone app" }
        val installedAccessibility = checkNotNull(accessibility?.installedAccessibilityServiceList)
        val services = packages.getPackageInfo(packageName,
            PackageManager.GET_SERVICES or PackageManager.MATCH_DISABLED_COMPONENTS).services.orEmpty()
        val essentialServicePermissions = setOf(
            Manifest.permission.BIND_ACCESSIBILITY_SERVICE,
            Manifest.permission.BIND_TELECOM_CONNECTION_SERVICE,
            Manifest.permission.BIND_INCALL_SERVICE,
        )
        return packageName != systemPhone && packageName != defaultPhone &&
            installedAccessibility.none { it.resolveInfo.serviceInfo.packageName == packageName } &&
            services.none { it.permission in essentialServicePermissions } &&
            manager.activeAdmins.orEmpty().none { it.packageName == packageName }
    }

    private fun isBlocked(control: Control): Boolean = when (control) {
        Control.CAMERA -> manager.getCameraDisabled(admin)
        Control.SCREEN_CAPTURE -> manager.getScreenCaptureDisabled(admin)
        Control.LOCATION_SHARING -> manager.getUserRestrictions(admin).getBoolean(UserManager.DISALLOW_SHARE_LOCATION)
    }
}
