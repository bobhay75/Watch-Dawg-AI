package com.bobsome1.watchdawg.sensor

import android.content.Context
import android.content.pm.PackageManager

/** Owner-selected identity references for the local review screen. */
internal class OwnerAppBaseline(context: Context) {
    private val packages = context.packageManager
    private val preferences = context.getSharedPreferences("deep-sentinel-app-baselines", Context.MODE_PRIVATE)

    data class Identity(val uid: Int, val fingerprints: List<String>, val uniqueUid: Boolean) {
        fun reference() = "$uid:${fingerprints.joinToString(",")}:$uniqueUid"
    }

    data class Review(val packageName: String, val identity: Identity?, val baseline: String?)

    fun savedPackages(): List<String> = preferences.all.keys.filter(::isPackageName).sorted()

    fun read(packageName: String): Review {
        require(isPackageName(packageName))
        return Review(packageName, installedIdentity(packageName), preferences.getString(packageName, null))
    }

    fun save(review: Review) {
        val identity = review.identity ?: error("Android did not report this app's identity")
        check(identity.uniqueUid && identity.fingerprints.isNotEmpty())
        check(installedIdentity(review.packageName) == identity) { "Android app identity changed during review" }
        check(preferences.edit().putString(review.packageName, identity.reference()).commit())
    }

    fun remove(packageName: String) {
        require(isPackageName(packageName))
        check(preferences.edit().remove(packageName).commit())
    }

    @Suppress("DEPRECATION")
    private fun installedIdentity(packageName: String): Identity? {
        val info = try {
            packages.getPackageInfo(packageName, SensorPackageIdentity.flags())
        } catch (_: PackageManager.NameNotFoundException) {
            return null
        }
        val uid = info.applicationInfo?.uid?.takeIf { it >= 0 } ?: return null
        val uniqueUid = packages.getPackagesForUid(uid).orEmpty().distinct() == listOf(packageName)
        return Identity(uid, SensorPackageIdentity.currentFingerprints(info), uniqueUid)
    }

    companion object {
        private val PACKAGE_NAME = Regex("[A-Za-z0-9_]+(?:\\.[A-Za-z0-9_]+)*")

        fun isPackageName(name: String): Boolean = name.length in 1..255 && PACKAGE_NAME.matches(name)
    }
}
