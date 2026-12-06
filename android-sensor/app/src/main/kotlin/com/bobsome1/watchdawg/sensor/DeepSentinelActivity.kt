package com.bobsome1.watchdawg.sensor

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.Activity
import android.app.AlertDialog
import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.provider.Settings
import android.provider.Telephony
import android.telecom.TelecomManager
import android.view.WindowManager
import android.view.accessibility.AccessibilityManager
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import java.time.Instant
import java.util.concurrent.Executors

class DeepSentinelActivity : Activity() {
    private val handler = Handler(Looper.getMainLooper())
    private val expireSession = Runnable { lockDashboard() }
    private var expiresAt = 0L
    private var evidenceInProgress = false
    private var pendingExport: PendingExport? = null
    private var evidenceDialog: AlertDialog? = null

    private data class PendingExport(val bytes: ByteArray, val expiresAt: Long)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
    }

    override fun onResume() {
        super.onResume()
        if (isUnlocked()) showDashboard() else lockDashboard()
    }

    override fun onStop() {
        lockDashboard()
        super.onStop()
    }

    @Deprecated("The platform credential confirmation activity returns its result through this callback")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == EXPORT_EVIDENCE) {
            val export = pendingExport
            pendingExport = null
            val destination = data?.data
            if (resultCode == RESULT_OK && destination != null && export != null) {
                saveExport(export, destination)
            }
        }
        if (requestCode == CONFIRM_CREDENTIAL && resultCode == RESULT_OK) {
            expiresAt = SystemClock.elapsedRealtime() + SESSION_MILLIS
            handler.removeCallbacks(expireSession)
            handler.postDelayed(expireSession, SESSION_MILLIS)
            showDashboard()
        }
    }

    private fun isUnlocked() = SystemClock.elapsedRealtime() < expiresAt &&
        !getSystemService(KeyguardManager::class.java).isDeviceLocked

    private fun lockDashboard() {
        handler.removeCallbacks(expireSession)
        dismissEvidenceDialog()
        expiresAt = 0L
        val content = screen()
        content.heading("Deep Sentinel")
        content.line("Consumer preview. Confirm your Android screen lock to review security posture. " +
            "Posture is read locally. You can choose to record or export the displayed types of observations.")
        content.button("Unlock with Android screen lock") { confirmCredential() }
    }

    @Suppress("DEPRECATION")
    private fun confirmCredential() {
        val intent = getSystemService(KeyguardManager::class.java)
            .createConfirmDeviceCredentialIntent("Deep Sentinel", "Review this device’s security posture")
        if (intent == null) {
            showMessage("Set up an Android PIN, pattern, or password first.")
            openSettings(Settings.ACTION_SECURITY_SETTINGS)
            return
        }
        try {
            startActivityForResult(intent, CONFIRM_CREDENTIAL)
        } catch (_: ActivityNotFoundException) {
            showMessage("Android credential confirmation unavailable")
        } catch (_: SecurityException) {
            showMessage("Android denied access to credential confirmation")
        }
    }

    private fun screen(): LinearLayout {
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(24), dp(20), dp(24))
        }
        setContentView(ScrollView(this).apply {
            fitsSystemWindows = true
            addView(content)
        })
        return content
    }

    private fun showDashboard() {
        if (!isUnlocked()) {
            lockDashboard()
            return
        }
        val content = screen()
        content.heading("Deep Sentinel")
        content.line("Consumer preview. The observations below come from this Android user. " +
            "The dashboard reads settings when opened or refreshed. BlackBox records only on request.")
        content.line("Managed enforcement and Hardened AOSP integration · Unsupported")
        content.heading("Android security posture")
        content.line("Device credential · " + observe {
            getSystemService(KeyguardManager::class.java).let {
                if (it.isDeviceSecure) "Monitoring only · Configured" else "Monitoring only · Absent"
            }
        })
        content.line("Enabled accessibility services · " + observe {
            "Monitoring only · ${accessibilityCount()} reported"
        })
        content.line("Active device administrators · " + observe {
            "Monitoring only · ${adminCount()} reported"
        })
        content.button("Review remote-access posture") { showRemoteAccessPosture() }
        content.button("Review default communication apps") { showCommunicationPosture() }
        content.button("Refresh security posture") { showDashboard() }
        content.button("Lock dashboard") { lockDashboard() }
        content.button("Open Android accessibility settings") {
            openSettings(Settings.ACTION_ACCESSIBILITY_SETTINGS)
        }
        content.button("Open Android security settings") { openSettings(Settings.ACTION_SECURITY_SETTINGS) }

        content.heading("BlackBox evidence")
        content.line("Record credential presence and service counts with a timestamp. " +
            "Records are encrypted on this device. Signed exports identify this installation " +
            "and go to the file provider you choose.")
        content.button("Record current posture") {
            if (isUnlocked()) {
                val posture = runCatching { readPosture() }.getOrElse {
                    showMessage("Android posture unavailable")
                    return@button
                }
                runEvidenceTask(
                    { DeepSentinelEvidence.append(applicationContext, posture, retentionLimit()) },
                    { showMessage("Recorded posture event ${it.sequence}") },
                )
            }
        }
        content.button("Review evidence") {
            runEvidenceTask(
                { DeepSentinelEvidence.history(applicationContext) },
                { showHistory(it) },
            )
        }
        content.button("Evidence retention · ${retentionLimit()} records") { chooseRetention() }
        content.button("Export signed evidence") {
            runEvidenceTask({ DeepSentinelEvidence.signedExport(applicationContext) }) { openExportPicker(it) }
        }

        val blackBoxState = runCatching {
            if (DeepSentinelEvidence.history(applicationContext).isEmpty()) {
                CapabilityState.DISABLED
            } else {
                CapabilityState.MONITORING_ONLY
            }
        }.getOrDefault(CapabilityState.ERROR)
        content.heading("Module coverage")
        DeepSentinelCapabilities.consumer(
            periodicCollectionEnabled = CollectionScheduler.isEnabled(this),
            usageAccessGranted = SnapshotCollector.hasUsageAccess(this),
            secureWindowVerified =
                (window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE) != 0,
            blackBoxState = blackBoxState
        ).forEach { capability ->
            content.line("${capability.name} · ${capability.state.label}\n${capability.detail}")
        }
        if (blackBoxState == CapabilityState.ERROR) {
            content.line("BlackBox could not verify its local evidence journal. Do not rely on stored records.")
        }
    }

    private fun showRemoteAccessPosture() {
        if (!isUnlocked()) return
        val content = screen()
        content.heading("Remote-access posture")
        content.line("Monitoring only. Android reports these settings for the current user. " +
            "Services and administrators can support legitimate accessibility or management.")
        content.heading("Enabled accessibility services")
        content.line(observe {
            enabledAccessibilityServices().sortedBy { it.id }.joinToString("\n\n") { service ->
                val capabilities = mutableListOf<String>()
                if (service.capabilities and AccessibilityServiceInfo.CAPABILITY_CAN_RETRIEVE_WINDOW_CONTENT != 0) {
                    capabilities.add("Can retrieve window content")
                }
                if (service.capabilities and AccessibilityServiceInfo.CAPABILITY_CAN_PERFORM_GESTURES != 0) {
                    capabilities.add("Can perform gestures")
                }
                listOf(service.id).plus(capabilities).joinToString("\n")
            }.ifEmpty { "Android reports no enabled services." }
        })
        content.heading("Active device administrators")
        content.line(observe {
            activeAdmins().map { it.flattenToShortString() }.sorted().joinToString("\n")
                .ifEmpty { "Android reports no active administrators." }
        })
        content.heading("Debugging settings")
        content.line("Developer options · " + readGlobalToggle(Settings.Global.DEVELOPMENT_SETTINGS_ENABLED))
        content.line("ADB debugging setting · " + readGlobalToggle(Settings.Global.ADB_ENABLED))
        content.button("Return to dashboard") { showDashboard() }
    }

    private fun showCommunicationPosture() {
        if (!isUnlocked()) return
        val content = screen()
        content.heading("Default communication apps")
        content.line("Monitoring only. Default app assignments come from Android for this user. " +
            "This review reads no calls or messages.")
        content.line("Phone app · " + observe {
            getSystemService(TelecomManager::class.java)?.defaultDialerPackage ?: "Unverified · Not reported"
        })
        content.line("Messaging app · " + observe { Telephony.Sms.getDefaultSmsPackage(this) ?: "Unverified · Not reported" })
        content.line("Carrier forwarding, linked devices and independent modem activity · Unsupported")
        content.button("Return to dashboard") { showDashboard() }
    }

    private fun readGlobalToggle(setting: String) = observe {
        when (Settings.Global.getString(contentResolver, setting)) {
            "1" -> "Enabled"
            "0" -> "Disabled"
            else -> "Unverified · Not reported"
        }
    }

    private fun enabledAccessibilityServices() = getSystemService(AccessibilityManager::class.java)
        .getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)

    private fun activeAdmins() = getSystemService(DevicePolicyManager::class.java).activeAdmins.orEmpty()

    private fun accessibilityCount() = enabledAccessibilityServices().size

    private fun adminCount() = activeAdmins().size

    private fun readPosture() = DeepSentinelEvidence.Posture(
        getSystemService(KeyguardManager::class.java).isDeviceSecure,
        accessibilityCount(),
        adminCount(),
    )

    private fun evidencePreferences() = getSharedPreferences("deep-sentinel-evidence", MODE_PRIVATE)

    private fun retentionLimit() = evidencePreferences().getInt("retention", 32)

    private fun chooseRetention() {
        if (!isUnlocked()) return
        AlertDialog.Builder(this)
            .setTitle("Maximum retained records")
            .setItems(arrayOf("16", "32", "128")) { _, index ->
                val limit = intArrayOf(16, 32, DeepSentinelEvidence.MAX_RECORDS)[index]
                AlertDialog.Builder(this)
                    .setTitle("Keep up to \$limit records?")
                    .setMessage("Reducing retention permanently removes older records from this device.")
                    .setPositiveButton("Apply") { _, _ ->
                        runEvidenceTask({
                            DeepSentinelEvidence.retain(applicationContext, limit)
                            check(evidencePreferences().edit().putInt("retention", limit).commit())
                        }) { dismissEvidenceDialog(); showDashboard() }
                    }
                    .setNegativeButton("Cancel", null)
                    .show().also { evidenceDialog = it }
            }
            .setNegativeButton("Cancel", null)
            .show().also { evidenceDialog = it }
    }

    private fun dismissEvidenceDialog() {
        evidenceDialog?.dismiss()
        evidenceDialog = null
    }

    private fun showHistory(records: List<DeepSentinelEvidence.Record>) {
        val lines = records.asReversed().take(10).joinToString("\n\n") { record ->
            val posture = record.posture
            val credential = if (posture.credentialConfigured) "configured" else "absent"
            "#${record.sequence} · ${Instant.ofEpochMilli(record.recordedAtMillis)}\n" +
                "Credential \$credential · ${posture.accessibilityServices} accessibility services · " +
                "${posture.deviceAdmins} administrators"
        }
        val dialog = AlertDialog.Builder(this)
            .setTitle("Recent verified evidence")
            .setMessage(lines.ifEmpty { "No posture records yet." })
            .setPositiveButton("Close", null)
            .create()
        dialog.setOnShowListener {
            dialog.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        dialog.show()
        evidenceDialog = dialog
    }

    private fun <T> runEvidenceTask(task: () -> T, finish: (T) -> Unit) {
        if (!isUnlocked() || evidenceInProgress) return
        val session = expiresAt
        evidenceInProgress = true
        evidenceExecutor.execute {
            val result = runCatching { task() }
            runOnUiThread {
                evidenceInProgress = false
                if (isDestroyed || !isUnlocked() || session != expiresAt) return@runOnUiThread
                result.fold(finish) { showMessage("Evidence operation failed. Review storage and retry.") }
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun openExportPicker(bytes: ByteArray?) {
        if (bytes == null) {
            showMessage("Record evidence before exporting.")
            return
        }
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT)
            .addCategory(Intent.CATEGORY_OPENABLE)
            .setType("application/json")
            .putExtra(Intent.EXTRA_TITLE, "deep-sentinel-evidence.json")
        pendingExport = PendingExport(bytes, expiresAt)
        try {
            startActivityForResult(intent, EXPORT_EVIDENCE)
        } catch (_: ActivityNotFoundException) {
            pendingExport = null
            showMessage("No Android file provider is available.")
        } catch (_: SecurityException) {
            pendingExport = null
            showMessage("Android denied access to the export picker.")
        }
    }

    private fun saveExport(export: PendingExport, destination: Uri) {
        if (destination.scheme != "content" || SystemClock.elapsedRealtime() >= export.expiresAt ||
            getSystemService(KeyguardManager::class.java).isDeviceLocked) {
            showMessage("Export expired or destination unavailable. Unlock and try again.")
            return
        }
        val resolver = contentResolver
        evidenceExecutor.execute {
            val result = runCatching {
                checkNotNull(resolver.openOutputStream(destination, "wt")).use { it.write(export.bytes) }
            }
            runOnUiThread {
                if (!isDestroyed) showMessage(if (result.isSuccess) "Signed evidence exported" else "Export failed")
            }
        }
    }

    private fun observe(read: () -> String): String = try {
        read()
    } catch (_: SecurityException) {
        "Error · Android denied access"
    }

    private fun openSettings(action: String) {
        try {
            startActivity(Intent(action))
        } catch (_: ActivityNotFoundException) {
            showMessage("Android settings unavailable")
        } catch (_: SecurityException) {
            showMessage("Android denied access to settings")
        }
    }

    private fun showMessage(message: String) = Toast.makeText(this, message, Toast.LENGTH_SHORT).show()

    private fun LinearLayout.heading(label: String) = addView(TextView(this@DeepSentinelActivity).apply {
        text = label
        textSize = 22f
        setPadding(0, dp(16), 0, dp(8))
        if (Build.VERSION.SDK_INT >= 28) isAccessibilityHeading = true
    })

    private fun LinearLayout.line(label: String) = addView(TextView(this@DeepSentinelActivity).apply {
        text = label
        textSize = 16f
        setPadding(0, 0, 0, dp(12))
    })

    private fun LinearLayout.button(label: String, action: () -> Unit) =
        addView(Button(this@DeepSentinelActivity).apply {
            text = label
            setOnClickListener { action() }
        })

    private fun dp(value: Int) = (resources.displayMetrics.density * value + 0.5f).toInt()

    private companion object {
        val evidenceExecutor = Executors.newSingleThreadExecutor()
        const val EXPORT_EVIDENCE = 2
        const val CONFIRM_CREDENTIAL = 1
        const val SESSION_MILLIS = 60_000L
    }
}
