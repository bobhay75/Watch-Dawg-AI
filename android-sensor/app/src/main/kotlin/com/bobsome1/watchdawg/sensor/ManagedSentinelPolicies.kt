package com.bobsome1.watchdawg.sensor

import android.Manifest
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.UserManager
import android.telecom.TelecomManager
import android.provider.Telephony
import android.view.accessibility.AccessibilityManager

internal class ManagedSentinelPolicies(private val context: Context) {
    data class PermissionTarget(val packageName: String, val uid: Int, val signerFingerprints: List<String>)
    data class AppPermissionPolicy(
        val permission: AppPermission,
        val target: PermissionTarget,
        val deniedByOwner: Boolean,
        val effectiveGrant: Boolean,
        val denialAvailable: Boolean,
    )

    data class Containment(val target: PermissionTarget, val suspended: Boolean, val available: Boolean)

    enum class AppPermission(val permission: String, val label: String, val module: String) {
        CAMERA(Manifest.permission.CAMERA, "camera", "EyeLock"),
        MICROPHONE(Manifest.permission.RECORD_AUDIO, "microphone", "MicLock"),
        BACKGROUND_LOCATION(Manifest.permission.ACCESS_BACKGROUND_LOCATION, "background location", "GeoLock"),
    }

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

    fun set(control: Control, blocked: Boolean, isAuthorized: () -> Boolean) {
        check(isEnrolled()) { "Android device-owner enrollment is required" }
        check(isAuthorized()) { "The owner's authorization expired" }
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

    fun readAppPermission(packageName: String, permission: AppPermission): AppPermissionPolicy {
        check(isEnrolled()) { "Android device-owner enrollment is required" }
        val target = resolvePermissionTarget(packageName, permission)
        val state = manager.getPermissionGrantState(admin, packageName, permission.permission)
        check(state == DevicePolicyManager.PERMISSION_GRANT_STATE_DEFAULT ||
            state == DevicePolicyManager.PERMISSION_GRANT_STATE_DENIED) {
            "An existing grant policy requires administrator review"
        }
        return AppPermissionPolicy(permission, target, state == DevicePolicyManager.PERMISSION_GRANT_STATE_DENIED,
            packages.checkPermission(permission.permission, packageName) == PackageManager.PERMISSION_GRANTED,
            runCatching { canDenyAppPermission(packageName) }.getOrDefault(false))
    }

    fun setAppPermission(expected: AppPermissionPolicy, denied: Boolean,
        isAuthorized: () -> Boolean): AppPermissionPolicy {
        val current = readAppPermission(expected.target.packageName, expected.permission)
        check(current == expected) { "The selected app or its permission changed" }
        check(!denied || current.denialAvailable) { "This app is excluded from permission denial or Android could not verify its roles" }
        val desired = if (denied) DevicePolicyManager.PERMISSION_GRANT_STATE_DENIED
            else DevicePolicyManager.PERMISSION_GRANT_STATE_DEFAULT
        check(isAuthorized()) { "The owner's authorization expired" }
        check(manager.setPermissionGrantState(admin, current.target.packageName, current.permission.permission, desired)) {
            "Android rejected the requested app permission policy"
        }
        return readAppPermission(current.target.packageName, current.permission).also {
            check(it.target == current.target && it.deniedByOwner == denied && (!denied || !it.effectiveGrant)) {
                "Android did not confirm the requested app permission policy"
            }
        }
    }

    fun readContainment(packageName: String): Containment {
        check(isEnrolled()) { "Android device-owner enrollment is required" }
        val target = resolvePermissionTarget(packageName, null)
        val available = runCatching {
            canDenyAppPermission(packageName) && !packages.queryIntentActivities(
                Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME), PackageManager.MATCH_DEFAULT_ONLY,
            ).any { it.activityInfo.packageName == packageName } &&
                packageName != checkNotNull(Telephony.Sms.getDefaultSmsPackage(context))
        }.getOrDefault(false)
        return Containment(target, manager.isPackageSuspended(admin, packageName), available)
    }

    fun setContainment(expected: Containment, suspended: Boolean, isAuthorized: () -> Boolean): Containment {
        val current = readContainment(expected.target.packageName)
        check(current == expected) { "The selected app or its Android suspension changed" }
        check(!suspended || current.available) { "This app is excluded from containment or its roles are unavailable" }
        check(isAuthorized()) { "The owner's authorization expired" }
        val rejected = manager.setPackagesSuspended(admin, arrayOf(current.target.packageName), suspended)
        check(rejected.isEmpty()) { "Android rejected the suspension change" }
        return readContainment(current.target.packageName).also {
            check(it.target == current.target && it.suspended == suspended) {
                "Android did not confirm the requested suspension change"
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun resolvePermissionTarget(packageName: String, permission: AppPermission?): PermissionTarget {
        val info = packages.getPackageInfo(packageName,
            SensorPackageIdentity.flags() or PackageManager.GET_PERMISSIONS)
        val application = checkNotNull(info.applicationInfo)
        check(info.packageName == packageName && packageName != app && info.sharedUserId == null &&
            application.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0 &&
            packages.getPackagesForUid(application.uid)?.toSet() == setOf(packageName) &&
            (permission == null || info.requestedPermissions.orEmpty().contains(permission.permission))) {
            "Select an eligible non-system app with a dedicated UID" +
                (permission?.let { " and the declared ${it.label} permission" } ?: "")
        }
        val signers = SensorPackageIdentity.currentFingerprints(info)
        check(signers.isNotEmpty()) { "Android did not provide a signing identity" }
        return PermissionTarget(packageName, application.uid, signers)
    }

    private fun canDenyAppPermission(packageName: String): Boolean {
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
