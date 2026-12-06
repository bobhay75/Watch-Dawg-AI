package com.bobsome1.watchdawg.sensor

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.Activity
import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.content.ActivityNotFoundException
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.provider.Settings
import android.view.WindowManager
import android.view.accessibility.AccessibilityManager
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast

class DeepSentinelActivity : Activity() {
    private val handler = Handler(Looper.getMainLooper())
    private val expireSession = Runnable { lockDashboard() }
    private var expiresAt = 0L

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
        if (requestCode == CONFIRM_CREDENTIAL && resultCode == RESULT_OK) {
            expiresAt = SystemClock.elapsedRealtime() + SESSION_MILLIS
            handler.postDelayed(expireSession, SESSION_MILLIS)
        }
    }

    private fun isUnlocked() = SystemClock.elapsedRealtime() < expiresAt &&
        !getSystemService(KeyguardManager::class.java).isDeviceLocked

    private fun lockDashboard() {
        handler.removeCallbacks(expireSession)
        expiresAt = 0L
        val content = screen()
        content.heading("Deep Sentinel")
        content.line("Consumer preview. Confirm your Android screen lock to review security posture. " +
            "This app reads the displayed settings locally and does not save or send them.")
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
            "The dashboard reads settings when opened or refreshed and saves and sends no observations.")
        content.line("Managed enforcement and Hardened AOSP integration · Unsupported")
        content.heading("Android security posture")
        content.line("Device credential · " + observe {
            getSystemService(KeyguardManager::class.java).let {
                if (it.isDeviceSecure) "Monitoring only · Configured" else "Monitoring only · Absent"
            }
        })
        content.line("Enabled accessibility services · " + observe {
            val manager = getSystemService(AccessibilityManager::class.java)
            val count = manager.getEnabledAccessibilityServiceList(
                AccessibilityServiceInfo.FEEDBACK_ALL_MASK
            ).size
            "Monitoring only · $count reported"
        })
        content.line("Active device administrators · " + observe {
            val manager = getSystemService(DevicePolicyManager::class.java)
            "Monitoring only · ${manager.activeAdmins.orEmpty().size} reported"
        })
        content.button("Refresh security posture") { showDashboard() }
        content.button("Lock dashboard") { lockDashboard() }
        content.button("Open Android accessibility settings") {
            openSettings(Settings.ACTION_ACCESSIBILITY_SETTINGS)
        }
        content.button("Open Android security settings") { openSettings(Settings.ACTION_SECURITY_SETTINGS) }

        content.heading("Module coverage")
        content.line("GateKeeper · Unsupported\nTemporary permission authorization is unavailable.")
        content.line("EyeLock · Unsupported\nCamera access control is unavailable.")
        content.line("MicLock · Unsupported\nMicrophone access control is unavailable.")
        content.line("MirrorLock · Unverified\nThis screen requests Android secure-window protection. " +
            "System-wide capture detection is unsupported.")
        content.line("GhostWatch · Monitoring only\nPosture counts above show Android-reported configuration. " +
            "An enabled service or administrator can be legitimate.")
        content.line("SignalGuard · Unsupported\nSIM and call-forwarding monitoring are unavailable.")
        content.line("NetGuard · Disabled\nThis build has no local VPN firewall.")
        content.line("GeoLock · Unsupported\nLocation access control is unavailable.")
        content.line("BlackBox · Disabled\nDeep Sentinel evidence recording is unavailable.")
        content.line("Deadbolt · Disabled\nEmergency lockdown is unavailable.")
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
        const val CONFIRM_CREDENTIAL = 1
        const val SESSION_MILLIS = 60_000L
    }
}
