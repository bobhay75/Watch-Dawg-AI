package com.bobsome1.watchdawg.sensor

import android.Manifest
import android.accessibilityservice.AccessibilityServiceInfo
import android.annotation.TargetApi
import android.app.Activity
import android.app.AlertDialog
import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.content.ActivityNotFoundException
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.PackageInfo
import android.database.ContentObserver
import android.hardware.camera2.CameraManager
import android.location.LocationManager
import android.media.AudioManager
import android.media.AudioRecordingConfiguration
import android.hardware.display.DisplayManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.TrafficStats
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.os.Process
import android.os.SystemClock
import android.os.UserManager
import android.provider.Settings
import android.provider.Telephony
import android.service.notification.NotificationListenerService
import android.telecom.TelecomManager
import android.telephony.SubscriptionManager
import android.view.View
import android.view.Window
import android.view.WindowManager
import android.view.accessibility.AccessibilityManager
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import com.bobsome1.watchdawg.netguard.NetGuardTcpTestExchange
import com.bobsome1.watchdawg.netguard.ProtectedTcpConnector
import java.net.DatagramPacket
import java.net.InetSocketAddress
import java.net.Socket
import java.net.DatagramSocket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.security.SecureRandom
import java.time.Instant
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicReference
import java.util.function.Consumer

class DeepSentinelActivity : Activity() {
    private val handler = Handler(Looper.getMainLooper())
    private var countdownLabel: TextView? = null
    private val updateCountdown = Runnable { renderCountdown() }
    private val isManagedPreview get() = packageName == "com.bobsome1.watchdawg.sensor.managed"
    private val editionLabel get() = when {
        isManagedPreview -> "Managed test preview"
        packageName == "com.bobsome1.watchdawg.sensor.vpnpreview" -> "VPN test preview"
        else -> "Consumer preview"
    }
    private val gateKeeper = GateKeeper(SystemClock::elapsedRealtime) {
        !getSystemService(PowerManager::class.java).isInteractive ||
            getSystemService(KeyguardManager::class.java).isDeviceLocked
    }
    private val screenOff = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action == Intent.ACTION_SCREEN_OFF) lockDashboard()
        }
    }
    private val managedPolicies by lazy { ManagedSentinelPolicies(applicationContext) }
    private var dashboardTaskInProgress = false
    private var defaultNetworkCallback: ConnectivityManager.NetworkCallback? = null
    private var screenRecordingCallback: Consumer<Int>? = null
    private var debuggingObserver: ContentObserver? = null
    private var locationReceiver: BroadcastReceiver? = null
    private var cameraAvailabilityCallback: CameraManager.AvailabilityCallback? = null
    private var audioRecordingCallback: AudioManager.AudioRecordingCallback? = null
    private var removeAccessibilityObserver: (() -> Unit)? = null
    private var previousDebugging: GhostWatchDebugging? = null
    private var credentialRequest: CredentialRequest? = null
    private val activeVpnProbe = AtomicReference<NetGuardVpnStartRequest.ProbeLease?>()
    private var probeCountdownLabel: TextView? = null
    private var cancelProbeButton: Button? = null
    private var tcpProbeResult: Pair<NetGuardVpnStartRequest.TcpProbeTarget, String>? = null
    private var vpnProbeResult: Pair<NetGuardVpnStartRequest.ProbeTarget, String>? = null
    private var pendingVpnReview: PendingVpnReview? = null
    private var pendingExport: PendingExport? = null
    private var previousSubscriptions: SignalGuardSubscriptions? = null
    private var previousCommunicationRoles: SignalGuardRoles? = null
    private var subscriptionObservation: Pair<SubscriptionManager, SubscriptionManager.OnSubscriptionsChangedListener>? = null
    private val previousLocationGrants = mutableMapOf<String, Set<String>>()
    private var evidenceDialog: AlertDialog? = null

    internal data class CredentialRequest(val recovering: Boolean, val deadboltRevision: Any) {
        fun authorizes(currentlyActive: Boolean, currentRevision: Any): Boolean =
            deadboltRevision === currentRevision && recovering == currentlyActive
    }

    private var credentialResultInvalidated = false

    private data class PendingVpnReview(
        val plan: NetGuardPolicyTrust.VpnPlan,
        val deadline: Long,
        val tcpTest: Boolean,
    )
    private data class PendingExport(val bytes: ByteArray, val lease: GateKeeper.Lease)
    private var outboundTotalLabel: TextView? = null
    private var vpnTrafficLabel: TextView? = null
    private var watchDawgVisibleInRecording = false

    private data class OutboundSample(val bytes: Long, val elapsedMillis: Long)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        protectWindow(window)
        val filter = IntentFilter(Intent.ACTION_SCREEN_OFF)
        if (Build.VERSION.SDK_INT >= 33) registerReceiver(screenOff, filter, RECEIVER_NOT_EXPORTED)
        else registerReceiver(screenOff, filter)
    }

    override fun onResume() {
        super.onResume()
        if (isDeadboltActive()) {
            gateKeeper.revokeAll()
            discardPendingExport()
        }
        if (isUnlocked()) showDashboard() else showLockedDashboard()
    }

    override fun onPause() {
        leaveDashboard()
        super.onPause()
    }

    @TargetApi(Build.VERSION_CODES.Q)
    override fun onTopResumedActivityChanged(isTopResumedActivity: Boolean) {
        super.onTopResumedActivityChanged(isTopResumedActivity)
        if (!isTopResumedActivity && countdownLabel != null) leaveDashboard()
    }

    private fun leaveDashboard() {
        previousSubscriptions = previousSubscriptions?.copy(assignments = null)
        gateKeeper.background(pendingExport != null)
        showLockedDashboard()
    }

    override fun onDestroy() {
        stopDefaultNetworkObservation()
        stopSubscriptionObservation()
        stopScreenRecordingObservation()
        stopDebuggingObservation()
        stopLocationObservation()
        stopCameraAvailabilityObservation()
        stopAudioRecordingObservation()
        stopAccessibilityObservation()
        previousDebugging = null
        previousSubscriptions = null
        previousCommunicationRoles = null
        unregisterReceiver(screenOff)
        gateKeeper.revokeAll()
        discardPendingExport()
        clearCountdown()
        super.onDestroy()
    }

    @Deprecated("The platform credential confirmation activity returns its result through this callback")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == NETGUARD_CONSENT) {
            val review = pendingVpnReview
            pendingVpnReview = null
            if (resultCode == RESULT_OK && review != null && SystemClock.elapsedRealtime() < review.deadline &&
                !isDeadboltActive() && !getSystemService(KeyguardManager::class.java).isDeviceLocked
            ) startVpnPreview(review)
        }
        if (requestCode == EXPORT_EVIDENCE) {
            val export = pendingExport
            pendingExport = null
            val destination = data?.data
            if (resultCode == RESULT_OK && destination != null && export != null) {
                saveExport(export, destination)
            } else {
                export?.let {
                    gateKeeper.cancelExport(it.lease)
                    it.bytes.fill(0)
                }
            }
        }
        if (requestCode == CONFIRM_CREDENTIAL) {
            val request = credentialRequest
            credentialRequest = null
            val wasInvalidated = credentialResultInvalidated
            credentialResultInvalidated = false
            if (resultCode == RESULT_OK && !wasInvalidated && request != null &&
                request.authorizes(isDeadboltActive(), deadboltRevision)
            ) {
                gateKeeper.credentialConfirmed()
                if (request.recovering && gateKeeper.dashboardLease() != null) {
                    if (!persistDeadbolt(false)) showMessage("Android could not save Deadbolt recovery. Try again.")
                }
                showDashboard()
            }
        }
    }

    private fun isUnlocked() = authorizedDashboardLease() != null

    private fun authorizedDashboardLease() = if (isDeadboltActive()) null else gateKeeper.dashboardLease()

    private fun isDeadboltActive() = deadboltActive(this)

    private fun lockDashboard() {
        pendingVpnReview = null
        previousSubscriptions = previousSubscriptions?.copy(assignments = null)
        if (credentialRequest != null) {
            credentialResultInvalidated = true
        }
        gateKeeper.revokeAll()
        discardPendingExport()
        showLockedDashboard()
    }

    private fun showLockedDashboard() {
        clearCountdown()
        dismissEvidenceDialog()
        val content = screen("Deep Sentinel")
        content.heading("Deep Sentinel")
        val edition = editionLabel
        val deadboltActive = isDeadboltActive()
        if (deadboltActive) {
            content.heading("Deadbolt is active")
            content.line("Deep Sentinel access and evidence export are locked. Confirm your Android screen lock to recover.")
        } else {
            content.line("$edition. Confirm your Android screen lock to review security posture. " +
                "Posture is read locally. You can choose to record or export the displayed types of observations.")
        }
        val action = if (deadboltActive) "Recover Deadbolt with Android screen lock" else "Unlock with Android screen lock"
        content.button(action) { confirmCredential() }
        if (!deadboltActive) {
            content.button("About Deep Sentinel") {
                showProtectedDialog(AlertDialog.Builder(this)
                    .setTitle("About Deep Sentinel")
                    .setMessage("Unlock with your Android screen lock to review security settings and app access. " +
                        "BlackBox records posture only when you ask. You can review, export, or delete that history. " +
                        "Android limits what Watch-Dawg can observe about other apps, calls, and screen sharing.")
                    .setPositiveButton("Close", null)
                    .create())
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun confirmCredential() {
        if (credentialRequest != null) return
        val deadboltActive = isDeadboltActive()
        val intent = getSystemService(KeyguardManager::class.java)
            .createConfirmDeviceCredentialIntent("Deep Sentinel", if (deadboltActive) "Recover from Deadbolt"
                else "Review this device’s security posture")
        if (intent == null) {
            showMessage("Set up an Android PIN, pattern, or password first.")
            openSettings(Settings.ACTION_SECURITY_SETTINGS)
            return
        }
        credentialRequest = CredentialRequest(deadboltActive, deadboltRevision)
        try {
            startActivityForResult(intent, CONFIRM_CREDENTIAL)
        } catch (_: ActivityNotFoundException) {
            credentialRequest = null
            showMessage("Android credential confirmation unavailable")
        } catch (_: SecurityException) {
            credentialRequest = null
            showMessage("Android denied access to credential confirmation")
        }
    }

    private fun screen(title: String): LinearLayout {
        clearCountdown()
        stopDefaultNetworkObservation()
        stopSubscriptionObservation()
        stopScreenRecordingObservation()
        stopDebuggingObservation()
        stopLocationObservation()
        stopCameraAvailabilityObservation()
        stopAudioRecordingObservation()
        stopAccessibilityObservation()
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            if (Build.VERSION.SDK_INT >= 28) accessibilityPaneTitle = title
            setPadding(dp(20), dp(24), dp(20), dp(24))
        }
        setContentView(ScrollView(this).apply {
            fitsSystemWindows = true
            addView(content)
        })
        return content
    }

    private fun dashboardScreen(title: String) = screen(title).apply {
        heading(title)
        button("Lock dashboard") { lockDashboard() }
        button("Engage Deadbolt") {
            if (!isUnlocked()) return@button
            deadboltWriteUncertain = true
            lockDashboard()
            if (!persistDeadbolt(true)) showMessage("Deadbolt is active now. Android could not save it for restart.")
        }
        countdownLabel = line("")
        renderCountdown()
    }

    private fun persistDeadbolt(active: Boolean): Boolean {
        deadboltRevision = Any()
        val saved = runCatching { getPreferences(MODE_PRIVATE).edit().putBoolean(DEADBOLT_ACTIVE, active).commit() }
            .getOrDefault(false)
        deadboltWriteUncertain = !saved
        return saved
    }

    private fun clearCountdown() {
        handler.removeCallbacks(updateCountdown)
        countdownLabel = null
        probeCountdownLabel = null
        outboundTotalLabel = null
        vpnTrafficLabel = null
        cancelProbeButton = null
        activeVpnProbe.getAndSet(null)?.close()
    }

    private fun renderProbeCountdown() {
        val active = activeVpnProbe.get()
        val remaining = (active?.expiresAtMillis ?: 0L) - SystemClock.elapsedRealtime()
        val status = NetGuardVpnStartRequest.status
        val ready = status == NetGuardVpnStartRequest.Status.OPEN || status == NetGuardVpnStartRequest.Status.TCP_OPEN
        val visible = remaining > 0 && active?.isClosed == false && isUnlocked() && ready
        probeCountdownLabel?.apply {
            visibility = if (visible) View.VISIBLE else View.GONE
            if (visible) text = "VPN test authorization ends in ${(remaining + 999L) / 1000L}s"
        }
        cancelProbeButton?.visibility = if (visible) View.VISIBLE else View.GONE
    }

    private fun renderCountdown() {
        val label = countdownLabel ?: return
        val remaining = (authorizedDashboardLease()?.expiresAt ?: 0L) - SystemClock.elapsedRealtime()
        if (remaining <= 0) {
            lockDashboard()
            return
        }
        val seconds = (remaining + 999L) / 1000L
        label.text = "Dashboard locks in ${seconds}s"
        outboundTotalLabel?.let { total ->
            total.text = outboundTotalText(readOutboundBytes())
        }
        vpnTrafficLabel?.let { traffic ->
            traffic.text = vpnTrafficText()
        }
        renderProbeCountdown()
        handler.postDelayed(updateCountdown, remaining - (seconds - 1) * 1000L)
    }

    private fun showDashboard() {
        if (!isUnlocked()) {
            lockDashboard()
            return
        }
        val content = dashboardScreen("Deep Sentinel")
        val managedPreview = isManagedPreview
        val managedEnrollment = if (managedPreview) {
            runCatching { managedPolicies.isEnrolled() }.getOrNull()
        } else null
        val edition = editionLabel
        content.line("$edition. The observations below come from this Android user. " +
            "The dashboard reads settings when opened or refreshed. BlackBox records only on request.")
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
        content.button("Review network activity") { showNetworkActivity() }
        content.button("Review sensor permissions") { showSensorPermissions() }
        content.button("Review app identity") { showAppIdentitySearch() }
        content.button("Review remote-access posture") { showRemoteAccessPosture() }
        content.button("Review communication posture") { showCommunicationPosture() }
        content.button("Refresh security posture") { showDashboard() }
        if (managedEnrollment == true) {
            content.button("Review Managed preview policies") { showManagedPolicies() }
        }
        content.button("Open Android accessibility settings") {
            openSettings(Settings.ACTION_ACCESSIBILITY_SETTINGS)
        }
        content.button("Open Android security settings") { openSettings(Settings.ACTION_SECURITY_SETTINGS) }

        content.heading("BlackBox evidence")
        content.line("Record credential presence and service counts with a timestamp. " +
            "Records are encrypted on this device. Signed exports identify this installation " +
            "and go to the file provider you choose.")
        content.button("Record current posture") {
            val session = authorizedDashboardLease() ?: return@button
            val posture = runCatching { readPosture() }.getOrElse {
                showMessage("Android posture unavailable")
                return@button
            }
            runDashboardTask({
                DeepSentinelEvidence.append(applicationContext, posture) { authorizedDashboardLease() === session }
            }) { showMessage("Recorded posture event ${it.sequence}") }
        }
        content.button("Review evidence") {
            runDashboardTask(
                { DeepSentinelEvidence.history(applicationContext) },
                finish = { showHistory(it) },
            )
        }
        val retentionButton = content.button("Evidence retention") { chooseRetention() }
        content.button("Export signed evidence") {
            runDashboardTask(
                { DeepSentinelEvidence.signedExport(applicationContext) },
                discard = { it?.fill(0) },
            ) { openExportPicker(it) }
        }

        content.button("Delete local BlackBox history") {
            val session = authorizedDashboardLease() ?: return@button
            showProtectedDialog(AlertDialog.Builder(this)
                .setTitle("Delete local BlackBox history?")
                .setMessage("This permanently removes BlackBox records from this app. " +
                    "Previously exported copies and other Watch-Dawg data stay where they are.")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Delete history") { _, _ ->
                    if (authorizedDashboardLease() !== session) return@setPositiveButton
                    runDashboardTask({
                        DeepSentinelEvidence.eraseHistory(applicationContext) {
                            authorizedDashboardLease() === session
                        }
                    }) { showMessage("Local BlackBox history deleted.") }
                }
                .create())
        }

        content.heading("Module coverage")
        val coverage = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        content.addView(coverage)
        val periodicCollection = CollectionScheduler.isEnabled(this)
        val usageAccess = SnapshotCollector.hasUsageAccess(this)
        val secureWindow = (window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE) != 0
        fun renderCoverage(blackBoxState: CapabilityState) {
            coverage.removeAllViews()
            val modules = DeepSentinelCapabilities.consumer(
                periodicCollectionEnabled = periodicCollection,
                usageAccessGranted = usageAccess,
                secureWindowVerified = secureWindow,
                blackBoxState = blackBoxState,
            )
            (modules + DeepSentinelCapabilities.managed(managedPreview, managedEnrollment) + DeepSentinelCapabilities.hardened())
                .forEach { coverage.line("${it.name} · ${it.state.label}\n${it.detail}") }
        }
        renderCoverage(CapabilityState.UNVERIFIED)
        dashboardExecutor.execute {
            val status = runCatching { DeepSentinelEvidence.status(applicationContext) }.getOrNull()
            runOnUiThread {
                if (!isDestroyed && isUnlocked() && coverage.isAttachedToWindow) {
                    val state = when {
                        status == null -> CapabilityState.ERROR
                        status.hasRecords -> CapabilityState.MONITORING_ONLY
                        else -> CapabilityState.DISABLED
                    }
                    renderCoverage(state)
                    if (status != null) retentionButton.text = "Evidence retention · ${status.retention} records"
                }
            }
        }
    }

    private fun readOutboundBytes(): Long? = runCatching {
        TrafficStats.getUidTxBytes(Process.myUid())
    }.getOrNull()

    private fun outboundTotalText(sent: Long?): String {
        val total = when {
            sent == null -> "Error · Android could not read the counter"
            sent < 0 -> "Unsupported · Android did not report a counter"
            else -> "Monitoring only · %,d bytes".format(sent)
        }
        return "Watch-Dawg outbound traffic since boot · $total"
    }

    private fun vpnTrafficText(): String {
        if (!NetGuardVpnStartRequest.status.tunnelOpened) return "Disabled · VPN preview session ended"
        val traffic = NetGuardVpnStartRequest.traffic
        val sent = "Monitoring only · %,d UDP datagrams sent · %,d payload bytes".format(
            traffic.forwardedDatagrams, traffic.forwardedPayloadBytes
        )
        val received = "%,d UDP replies returned · %,d frames denied by policy".format(
            traffic.returnedDatagrams, traffic.policyDeniedFrames
        )
        return buildString {
            append(sent).append('\n').append(received)
            traffic.uploadReviewThreshold?.let { threshold ->
                if (traffic.uploadReviewTriggered) {
                    append("\nReview suggested · The preview reached your %,d-byte session threshold.".format(threshold))
                } else {
                    append("\nSession upload review threshold · %,d payload bytes".format(threshold))
                }
            }
            if (watchDawgVisibleInRecording && traffic.uploadReviewTriggered) {
                append("\nReview suggested · Low severity. Android reports Watch-Dawg visible in a recording, " +
                    "and the VPN session has reached your cumulative UDP upload threshold.")
            }
            if (traffic.busyDrops > 0) {
                append("\n%,d UDP datagrams dropped while the preview was busy".format(traffic.busyDrops))
            }
            if (traffic.upstreamDrops > 0) {
                append("\n%,d UDP datagrams dropped because the upstream changed or was unavailable".format(traffic.upstreamDrops))
            }
        }
    }

    private fun reviewVpnUploadThreshold() {
        val session = authorizedDashboardLease() ?: return
        val reviewedTraffic = NetGuardVpnStartRequest.traffic
        fun applyThreshold(bytes: Long?) {
            if (authorizedDashboardLease() !== session) return
            if (!NetGuardVpnStartRequest.configureUploadReview(reviewedTraffic.sessionToken, bytes)) {
                showMessage("This VPN preview session ended. Review the current session to set a threshold.")
            }
        }
        val input = EditText(this).apply {
            id = android.R.id.edit
            hint = "Preview payload bytes"
            inputType = android.text.InputType.TYPE_CLASS_NUMBER
            setSingleLine()
            reviewedTraffic.uploadReviewThreshold?.let { setText(it.toString()) }
        }
        showProtectedDialog(AlertDialog.Builder(this)
            .setTitle("Session upload review threshold")
            .setMessage("Show a review notice when this VPN preview session sends the selected number of UDP payload bytes.")
            .setView(input)
            .setPositiveButton("Set threshold") { _, _ ->
                if (authorizedDashboardLease() !== session) return@setPositiveButton
                val bytes = input.text.toString().toLongOrNull()?.takeIf { it > 0 }
                if (bytes == null) showMessage("Enter a positive number of bytes.")
                else applyThreshold(bytes)
            }
            .setNeutralButton("Clear threshold") { _, _ ->
                applyThreshold(null)
            }
            .setNegativeButton("Cancel", null)
            .create())
    }

    private fun showNetworkActivity(previous: OutboundSample? = null) {
        if (!isUnlocked()) return
        val content = dashboardScreen("Network activity")
        observeDefaultNetwork(content)
        content.button("Review VPN in Android Settings") {
            openSettings(Settings.ACTION_VPN_SETTINGS)
        }
        val sent = readOutboundBytes()
        val sample = sent?.takeIf { it >= 0 }?.let { OutboundSample(it, SystemClock.elapsedRealtime()) }
        outboundTotalLabel = content.line(outboundTotalText(sent))
        if (sample != null && previous != null) {
            val millis = sample.elapsedMillis - previous.elapsedMillis
            val change = if (sample.bytes >= previous.bytes && millis > 0) {
                "%,d bytes over %.1f seconds".format(sample.bytes - previous.bytes, millis / 1000.0)
            } else {
                "Unverified · Counter or time changed unexpectedly"
            }
            content.line("Since the last refresh · $change")
        }
        content.line("These counters cover the Watch-Dawg Android UID.")
        content.button("Refresh outbound total") { showNetworkActivity(sample) }
        if (packageManager.resolveService(vpnPreviewIntent(), 0) != null && NetGuardVpnStartRequest.status.tunnelOpened) {
            content.heading("NetGuard VPN preview activity")
            val tcpTarget = NetGuardVpnStartRequest.tcpProbeTarget
            if (tcpTarget == null) vpnTrafficLabel = content.line(vpnTrafficText())
            if (Build.VERSION.SDK_INT >= 35) {
                val recording = content.line("Watch-Dawg recording visibility · Unverified · Waiting for Android")
                observeScreenRecording(recording)
            }
            if (tcpTarget != null) {
                content.line("One TCP test peer · ${endpointLabel(tcpTarget.destination)}")
                if (NetGuardVpnStartRequest.status == NetGuardVpnStartRequest.Status.TCP_OPEN) {
                    if (tcpProbeResult?.first !== tcpTarget) {
                        content.button("Review TCP test exchange") { confirmTcpProbe(tcpTarget) }
                    }
                    showProbeLeaseControls(content)
                    tcpProbeResult?.takeIf { it.first === tcpTarget }?.let { content.line(it.second) }
                }
            } else {
                content.line("The preview filters only Watch-Dawg traffic to destinations with signed UDP rules.")
                content.button("Set session upload review threshold") { reviewVpnUploadThreshold() }
            }
            content.line("Other destinations and apps use Android’s normal routing.")
            val target = NetGuardVpnStartRequest.probeTarget
            if (target != null && NetGuardVpnStartRequest.status == NetGuardVpnStartRequest.Status.OPEN) {
                val probeLabel = if (target.requestLease == null) "Send VPN test datagram" else "Authorize one VPN test datagram"
                content.button(probeLabel) { confirmVpnProbe(target, deniedPortTest = false) }
                if (target.requestLease != null) {
                    showProbeLeaseControls(content)
                }
                content.button("Test a denied VPN port") { confirmVpnProbe(target, deniedPortTest = true) }
                vpnProbeResult?.takeIf { it.first === target }?.let { content.line(it.second) }
            }
        }
        content.heading("Network coverage")
        content.line(if (packageName.endsWith(".tcppreview"))
            "TCP forwarding · Unverified · Fixed test exchange only"
        else "TCP forwarding · Unsupported in this build")
        content.line("Production outbound filtering and other apps' traffic · Unsupported")
        content.line("Bluetooth, USB, NFC, and tethered traffic · Unsupported")
        content.line("Cellular signaling and modem traffic · Unsupported")
        content.button("Review NetGuard policy signer") { showNetGuardPolicyTrust() }
        content.button("Return to dashboard") { showDashboard() }
    }

    private fun showProbeLeaseControls(content: LinearLayout) {
        probeCountdownLabel = content.line("").apply { visibility = View.GONE }
        cancelProbeButton = content.button("Revoke VPN test authorization") {
            activeVpnProbe.getAndSet(null)?.close()
            renderProbeCountdown()
        }.apply { visibility = View.GONE }
    }

    private fun endpointLabel(peer: NetGuardDestination): String =
        if (peer.ipVersion == 6) "[${peer.address}]:${peer.port}" else "${peer.address}:${peer.port}"

    private fun confirmTcpProbe(target: NetGuardVpnStartRequest.TcpProbeTarget) {
        val dashboard = authorizedDashboardLease() ?: return
        showProtectedDialog(AlertDialog.Builder(this)
            .setTitle("Authorize one TCP test exchange")
            .setMessage("Send a fixed test request to ${endpointLabel(target.destination)}. " +
                "The lease closes automatically. Start a new preview session to run another test.")
            .setPositiveButton("Send fixed test request") { _, _ ->
                if (authorizedDashboardLease() !== dashboard) return@setPositiveButton
                runDashboardTask({ sendTcpProbe(target, dashboard) }) { result ->
                    tcpProbeResult = target to result
                    showNetworkActivity()
                }
            }
            .setNegativeButton("Cancel", null)
            .create())
    }

    private fun sendTcpProbe(target: NetGuardVpnStartRequest.TcpProbeTarget, dashboard: GateKeeper.Lease): String {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return "Android VPN identity is unavailable."
        val connectivity = getSystemService(ConnectivityManager::class.java)
        val network = connectivity.activeNetwork ?: return "The preview network is unavailable."
        fun ready(): Boolean = NetGuardVpnStartRequest.tcpProbeTarget === target &&
            NetGuardVpnStartRequest.status == NetGuardVpnStartRequest.Status.TCP_OPEN &&
            authorizedDashboardLease() === dashboard && connectivity.activeNetwork == network &&
            connectivity.getNetworkCapabilities(network)?.let {
                it.hasTransport(NetworkCapabilities.TRANSPORT_VPN) && it.ownerUid == Process.myUid()
            } == true
        if (!ready()) return "The preview changed. Reopen network activity."
        val peer = target.destination
        val remote = NetGuardIpLiteral.parse(peer.address, peer.ipVersion) ?: return "The test peer is invalid."
        val local = NetGuardIpLiteral.parse(target.localAddress, peer.ipVersion) ?: return "The VPN address is invalid."
        return Socket().use { socket ->
            network.bindSocket(socket)
            socket.bind(InetSocketAddress(local, 0))
            val grant = target.requestLease(socket, dashboard.expiresAt, ::ready)
                ?: return "Android could not authorize the TCP test socket."
            activeVpnProbe.set(grant)
            runOnUiThread(::renderProbeCountdown)
            val request = NetGuardTcpTestExchange.request()
            val expectedReply = NetGuardTcpTestExchange.reply()
            val reply = ByteArray(expectedReply.size)
            try {
                fun authorized() = ready() && !grant.isClosed &&
                    SystemClock.elapsedRealtime() < grant.expiresAtMillis
                val remaining = grant.expiresAtMillis - SystemClock.elapsedRealtime()
                if (!authorized() || remaining <= 0) return "TCP test authorization ended."
                socket.connect(InetSocketAddress(remote, peer.port), remaining.toInt())
                if (!authorized()) return "TCP test authorization ended."
                socket.getOutputStream().write(request)
                if (ProtectedTcpConnector.readExact(socket, reply, grant.expiresAtMillis, ::authorized) &&
                    reply.contentEquals(expectedReply)
                ) {
                    "TCP test reply matched."
                } else {
                    "TCP test reply was incomplete, different, or outside the lease."
                }
            } catch (_: java.io.IOException) {
                "The TCP test did not complete within its authorization."
            } finally {
                request.fill(0)
                expectedReply.fill(0)
                reply.fill(0)
                grant.close()
                activeVpnProbe.compareAndSet(grant, null)
                runOnUiThread(::renderProbeCountdown)
            }
        }
    }

    private fun confirmVpnProbe(target: NetGuardVpnStartRequest.ProbeTarget, deniedPortTest: Boolean) {
        val peer = target.destination
        val port = if (deniedPortTest) target.deniedPort else peer.port
        val detail = when {
            deniedPortTest -> "The signed policy has no UDP rule for this port. Watch the host to check for leakage."
            target.requestLease != null -> "Authorize this test socket for up to three seconds while Watch-Dawg is in the foreground."
            else -> "Start your test echo listener first."
        }
        showProtectedDialog(AlertDialog.Builder(this)
            .setTitle("Send one VPN test datagram?")
            .setMessage("Send synthetic bytes to ${peer.address}, UDP port $port. $detail")
            .setPositiveButton("Send test datagram") { _, _ ->
                val dashboard = authorizedDashboardLease() ?: return@setPositiveButton
                runDashboardTask({ sendVpnProbe(target, deniedPortTest, dashboard) }) { result ->
                    vpnProbeResult = target to result
                    showNetworkActivity()
                }
            }
            .setNegativeButton("Cancel", null)
            .create())
    }

    private fun sendVpnProbe(
        target: NetGuardVpnStartRequest.ProbeTarget, deniedPortTest: Boolean, dashboard: GateKeeper.Lease,
    ): String {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return "Android VPN identity is unavailable."
        val connectivity = getSystemService(ConnectivityManager::class.java)
        val network = connectivity.activeNetwork ?: return "The preview network is unavailable."
        fun ready(): Boolean = NetGuardVpnStartRequest.probeTarget === target &&
            NetGuardVpnStartRequest.status == NetGuardVpnStartRequest.Status.OPEN &&
            authorizedDashboardLease() === dashboard &&
            connectivity.getNetworkCapabilities(network)?.let { capabilities ->
                capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                    capabilities.ownerUid == Process.myUid()
            } == true
        if (!ready()) return "The preview changed. Reopen network activity."
        val peer = target.destination
        val address = NetGuardIpLiteral.parse(peer.address, peer.ipVersion) ?: return "The test destination is invalid."
        val port = if (deniedPortTest) target.deniedPort else peer.port
        val marker = when {
            deniedPortTest -> "WATCHDAWG-DROP1:"
            target.requestLease != null -> "WATCHDAWG-LEASE:"
            else -> "WATCHDAWG-UDP-1:"
        }
        val nonce = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val request = marker.encodeToByteArray() + nonce
        nonce.fill(0)
        val response = ByteArray(request.size + 1)
        return try {
            DatagramSocket().use { client ->
                network.bindSocket(client)
                client.connect(address, port)
                client.soTimeout = 1200
                if (!ready()) return "The preview changed before the test datagram was sent."
                val authorizer = target.requestLease
                val grant = if (!deniedPortTest && authorizer != null) {
                    authorizer(client, dashboard.expiresAt, ::ready) ?: return "Android could not authorize the test socket."
                } else null
                if (grant != null) {
                    activeVpnProbe.set(grant)
                    runOnUiThread(::renderProbeCountdown)
                }
                try {
                    if (!ready() || grant?.isClosed == true) return "VPN test authorization ended."
                    if (grant != null) {
                        val remaining = grant.expiresAtMillis - SystemClock.elapsedRealtime()
                        if (remaining <= 0) return "VPN test authorization expired."
                        client.soTimeout = remaining.toInt()
                    }
                    client.send(DatagramPacket(request, request.size))
                    val reply = DatagramPacket(response, response.size)
                    client.receive(reply)
                    when {
                        grant?.isClosed == true -> "VPN test authorization ended."
                        grant != null && SystemClock.elapsedRealtime() >= grant.expiresAtMillis ->
                            "VPN test authorization expired."
                        !ready() -> "The preview changed during the test."
                        deniedPortTest -> "Unexpected reply from the denied test port."
                        reply.length == request.size && request.indices.all { request[it] == response[it] } ->
                            "VPN test reply matched."
                        else -> "The test listener returned a different reply."
                    }
                } catch (error: SocketTimeoutException) {
                    if (grant != null && SystemClock.elapsedRealtime() >= grant.expiresAtMillis) {
                        "VPN test authorization expired."
                    } else throw error
                } catch (error: SocketException) {
                    if (grant?.isClosed == true) "VPN test authorization ended." else throw error
                } finally {
                    if (grant != null) {
                        grant.close()
                        activeVpnProbe.compareAndSet(grant, null)
                        runOnUiThread(::renderProbeCountdown)
                    }
                }
            }
        } catch (_: SocketTimeoutException) {
            if (deniedPortTest) "No denied-port reply received. Check the host observation."
            else "No VPN test reply was received."
        } finally {
            request.fill(0)
            response.fill(0)
        }
    }

    private fun vpnPreviewIntent(): Intent {
        val service = if (packageName.endsWith(".tcppreview")) "NetGuardOwnerTcpVpnService"
            else "NetGuardOwnerVpnService"
        return Intent().setClassName(packageName, "com.bobsome1.watchdawg.sensor.$service")
    }

    @Suppress("DEPRECATION")
    private fun reviewVpnPreview(plan: NetGuardPolicyTrust.VpnPlan, tcpTest: Boolean = false) {
        val session = authorizedDashboardLease() ?: return
        val connectivity = getSystemService(ConnectivityManager::class.java)
        if (AndroidVpnPosture.read(connectivity) != AndroidVpnPosture.NON_VPN) {
            showMessage("Disconnect the active VPN before starting the preview.")
            return
        }
        val peer = plan.tcpProbeDestination
        if (tcpTest && (!packageName.endsWith(".tcppreview") ||
                plan.scope.packages != setOf(packageName) || peer == null)) return
        val destinations = plan.previewUdpRoutes.map { "${it.address}/${it.prefixLength}" }.sorted()
        showProtectedDialog(AlertDialog.Builder(this)
            .setTitle(if (tcpTest) "Start limited NetGuard TCP test" else "Start limited NetGuard VPN preview")
            .setMessage(if (tcpTest && peer != null) {
                "Route only Watch-Dawg traffic to the signed test address in revision ${plan.revision}. " +
                    "The test sends a fixed request to ${endpointLabel(peer)}. Other traffic from this app to that " +
                    "address may be interrupted. Other destinations and apps use Android’s normal routing. " +
                    "Android always-on and lockdown are unavailable."
            } else "This test build routes only Watch-Dawg traffic to the signed UDP destination addresses. " +
                "It forwards individual UDP exchanges. DNS is limited to signed names and direct A or AAAA answers. " +
                "Other traffic to those addresses may be interrupted. All other destinations and apps use Android’s normal routing. " +
                "Android always-on and lockdown are unavailable in this preview.\n\n" +
                "Signed UDP destinations in revision ${plan.revision}\n" + destinations.joinToString("\n"))
            .setPositiveButton("Request VPN access") { _, _ ->
                if (authorizedDashboardLease() !== session) return@setPositiveButton
                val consent = VpnService.prepare(this)
                val review = PendingVpnReview(plan, session.expiresAt, tcpTest)
                if (consent == null) startVpnPreview(review)
                else {
                    pendingVpnReview = review
                    if (runCatching { startActivityForResult(consent, NETGUARD_CONSENT) }.isFailure) {
                        pendingVpnReview = null
                        showMessage("Android VPN consent is unavailable.")
                    }
                }
            }
            .setNegativeButton("Cancel", null)
            .create())
    }

    private fun startVpnPreview(review: PendingVpnReview) {
        val request = NetGuardVpnStartRequest.offer(review.plan, review.deadline, review.tcpTest)
        val intent = vpnPreviewIntent().putExtra(NetGuardVpnStartRequest.NONCE, request)
        if (runCatching { startForegroundService(intent) }.getOrNull() == null) {
            NetGuardVpnStartRequest.take(request)
            NetGuardVpnStartRequest.status = NetGuardVpnStartRequest.Status.START_FAILED
            showMessage("Android could not start the VPN preview.")
        }
    }

    private fun stopVpnPreview() {
        if (runCatching { startService(vpnPreviewIntent().setAction(NetGuardVpnStartRequest.STOP)) }.isFailure) {
            showMessage("Android could not stop the preview. Disconnect in Android VPN settings.")
        }
    }

    private fun showNetGuardPolicyTrust(replacing: Boolean = false) {
        val trust = NetGuardPolicyTrust(applicationContext)
        runDashboardTask({
            val enrolled = trust.read()
            enrolled to enrolled?.let {
                runCatching {
                    val identity = AndroidNetGuardIdentitySource(
                        getSystemService(ConnectivityManager::class.java), packageManager
                    )
                    trust.reviewVpnPlan(identity)
                }
            }
        }) { (enrolled, staged) ->
            val content = dashboardScreen("NetGuard policy signer")
            content.line("Save the public key used to verify signed network rules.")
            if (enrolled != null && !replacing) {
                content.line("Signer SHA-256\n${enrolled.fingerprint}")
                content.line("Minimum policy revision ${enrolled.minimumRevision}")
                content.line(staged?.fold(
                    onSuccess = { policy ->
                        if (policy == null) "No signed policy staged"
                        else "Verified staged policy revision ${policy.first}"
                    },
                    onFailure = { "Error · Staged policy could not be verified" }
                ) ?: "No signed policy staged")
                staged?.getOrNull()?.let { (_, plan) ->
                    val scope = plan?.scope
                    content.line(if (scope == null) {
                        "VPN scope unavailable · Check Android support, installed app identities and destination rules."
                    } else {
                        "Signed policy scope · Apps ${scope.packages.size} · Destination addresses ${scope.routes.size}"
                    })
                }
                if (packageManager.resolveService(vpnPreviewIntent(), 0) != null) {
                    val status = NetGuardVpnStartRequest.status
                    content.line(status.label)
                    val plan = staged?.getOrNull()?.second
                    if (packageName.endsWith(".tcppreview") && plan?.scope?.packages == setOf(packageName)) {
                        val destination = plan.tcpProbeDestination
                        if (destination != null) {
                            content.line("Staged TCP test peer · ${endpointLabel(destination)}")
                            if (!status.tunnelOpened) {
                                content.button("Review limited TCP test") { reviewVpnPreview(plan, tcpTest = true) }
                            }
                        }
                    }
                    if (!status.tunnelOpened && plan?.scope?.packages == setOf(packageName)) {
                        if (plan.previewUdpRoutes.isNotEmpty()) {
                            content.line("Available preview routes · ${plan.previewUdpRoutes.size} destination addresses with UDP rules.")
                            content.button("Review limited VPN preview") { reviewVpnPreview(plan) }
                        } else if (!packageName.endsWith(".tcppreview") || plan.tcpProbeDestination == null) {
                            content.line("Unsupported · The preview requires a signed UDP rule that it can apply.")
                        }
                    }
                    content.button("Stop VPN preview") {
                        stopVpnPreview()
                        showNetGuardPolicyTrust()
                    }
                } else {
                    content.line("Unsupported · VPN activation is unavailable in this build")
                }
                content.button("Import signed NetGuard rules") { showNetGuardPolicyImport(trust, enrolled) }
                if (staged?.isSuccess == true && staged.getOrNull() == null) {
                    content.button("Replace signer before importing rules") { showNetGuardPolicyTrust(replacing = true) }
                } else {
                    content.button("Recover staged VPN policy") { showNetGuardPolicyRecovery(trust, enrolled) }
                }
            } else {
                if (enrolled != null) {
                    content.line("Current signer SHA-256\n${enrolled.fingerprint}")
                    content.line("Signer replacement is available when there is no staged policy.")
                    if (enrolled.lockedMinimum) {
                        content.line("The recovery minimum is ${enrolled.minimumRevision} and can only increase.")
                    }
                }
                val key = EditText(this).apply {
                    hint = "P-256 public key in Base64 DER format"
                    setSingleLine()
                }
                val revision = EditText(this).apply {
                    hint = "Minimum policy revision"
                    inputType = android.text.InputType.TYPE_CLASS_NUMBER
                    setSingleLine()
                }
                content.addView(key)
                content.addView(revision)
                content.button(if (enrolled == null) "Review signer enrollment" else "Review signer replacement") {
                    val session = authorizedDashboardLease() ?: return@button
                    val minimum = revision.text.toString().toLongOrNull()
                    val candidate = minimum?.let {
                        runCatching { NetGuardPolicyTrust.parse(key.text.toString().trim(), it) }.getOrNull()
                    }
                    if (candidate == null) {
                        showMessage("Enter a P-256 public key and a positive policy revision.")
                    } else if (enrolled?.lockedMinimum == true && candidate.minimumRevision < enrolled.minimumRevision) {
                        showMessage("The recovery minimum cannot be lowered.")
                    } else {
                        showProtectedDialog(AlertDialog.Builder(this)
                            .setTitle(if (enrolled == null) "Enroll NetGuard policy signer" else "Replace NetGuard policy signer")
                            .setMessage("Compare this fingerprint with the key owner’s record before enrolling.\n\n" +
                                "SHA-256\n${candidate.fingerprint}\n\nMinimum policy revision ${candidate.minimumRevision}")
                            .setPositiveButton(if (enrolled == null) "Enroll signer" else "Replace signer") { _, _ ->
                                if (authorizedDashboardLease() !== session) return@setPositiveButton
                                runDashboardTask({
                                    val authorized = { authorizedDashboardLease() === session }
                                    if (enrolled == null) trust.enroll(candidate, authorized)
                                    else trust.replaceBeforeImport(enrolled, candidate, authorized)
                                }) { showNetGuardPolicyTrust() }
                            }
                            .setNegativeButton("Cancel", null)
                            .create())
                    }
                }
            }
            content.button("Return to network activity") { showNetworkActivity() }
        }
    }

    private fun showNetGuardPolicyRecovery(trust: NetGuardPolicyTrust, enrollment: NetGuardPolicyTrust.Enrollment) {
        val content = dashboardScreen("Recover staged VPN policy")
        content.line("Enter a minimum revision above every policy you have signed for this device. " +
            "Use your signing records to find the highest revision if Android cannot verify the staged file.")
        val floor = EditText(this).apply {
            hint = "New minimum policy revision"
            inputType = android.text.InputType.TYPE_CLASS_NUMBER
            setSingleLine()
        }
        content.addView(floor)
        content.button("Review policy recovery") {
            val session = authorizedDashboardLease() ?: return@button
            val replacement = floor.text.toString().toLongOrNull()
            if (replacement == null) {
                showMessage("Enter a higher policy revision.")
                return@button
            }
            runDashboardTask({ trust.reviewReset(enrollment, replacement) }) { review ->
                if (!content.isAttachedToWindow) return@runDashboardTask
                if (review == null) {
                    showMessage("The revision must exceed the known policy floor and staged revision.")
                } else {
                    showProtectedDialog(AlertDialog.Builder(this)
                        .setTitle("Remove the staged VPN policy?")
                        .setMessage("The current policy will be removed. The enrolled signer will be kept, " +
                            "and future imports must be revision ${review.replacementMinimum} or higher.")
                        .setPositiveButton("Remove staged policy") { _, _ ->
                            if (authorizedDashboardLease() !== session) return@setPositiveButton
                            runDashboardTask({
                                trust.resetStagedPolicy(review) { authorizedDashboardLease() === session }
                            }) { changed ->
                                if (NetGuardVpnStartRequest.status.tunnelOpened) stopVpnPreview()
                                if (changed) showNetGuardPolicyTrust()
                                else showMessage("The stored policy changed. Reopen the recovery review.")
                            }
                        }
                        .setNegativeButton("Cancel", null)
                        .create())
                }
            }
        }
        content.button("Return to policy signer") { showNetGuardPolicyTrust() }
    }

    private fun showNetGuardPolicyImport(trust: NetGuardPolicyTrust, enrollment: NetGuardPolicyTrust.Enrollment) {
        if (!isUnlocked()) return
        val content = dashboardScreen("Import signed NetGuard rules")
        content.line("Paste the exact signed JSON and its Base64 signature. Imported rules are stored locally. Filtering remains unavailable.")
        val policy = EditText(this).apply {
            hint = "Signed policy JSON"
            maxLines = 6
            filters = arrayOf(android.text.InputFilter.LengthFilter(NetGuardPolicy.MAX_SIGNED_PAYLOAD_BYTES))
        }
        val signature = EditText(this).apply {
            hint = "Base64 signature"
            setSingleLine()
            filters = arrayOf(android.text.InputFilter.LengthFilter(NetGuardPolicy.MAX_SIGNATURE_BYTES / 3 * 4))
        }
        content.addView(policy)
        content.addView(signature)
        content.button("Review policy import") {
            val session = authorizedDashboardLease() ?: return@button
            val payload = policy.text.toString().toByteArray(Charsets.UTF_8)
            val signed = runCatching { java.util.Base64.getDecoder().decode(signature.text.toString().trim()) }.getOrNull()
            if (payload.size !in 1..NetGuardPolicy.MAX_SIGNED_PAYLOAD_BYTES ||
                signed == null || signed.size !in 1..NetGuardPolicy.MAX_SIGNATURE_BYTES) {
                showMessage("Enter the signed policy JSON and a valid Base64 signature.")
            } else {
                runDashboardTask({ trust.reviewPolicy(enrollment, payload, signed) }) { reviewed ->
                    if (!content.isAttachedToWindow) return@runDashboardTask
                    if (reviewed == null) {
                        showMessage("Policy rejected. Check the signature, format, and revision.")
                    } else {
                        showProtectedDialog(AlertDialog.Builder(this)
                            .setTitle("Import verified policy revision ${reviewed.revision}?")
                            .setMessage("Policy SHA-256\n${reviewed.payloadFingerprint}")
                            .setPositiveButton("Import policy") { _, _ ->
                                if (authorizedDashboardLease() !== session) return@setPositiveButton
                                runDashboardTask({
                                    trust.importPolicy(reviewed, payload, signed) { authorizedDashboardLease() === session }
                                }) { revision ->
                                    if (revision == null) showMessage("Policy rejected. Reopen the review and try again.")
                                    else {
                                        if (NetGuardVpnStartRequest.status.tunnelOpened) stopVpnPreview()
                                        showMessage("Imported policy revision $revision")
                                        showNetGuardPolicyTrust()
                                    }
                                }
                            }
                            .setNegativeButton("Cancel", null)
                            .create())
                    }
                }
            }
        }
        content.button("Return to signer review") { showNetGuardPolicyTrust() }
    }

    private fun observeDefaultNetwork(content: LinearLayout) {
        val connectivity = getSystemService(ConnectivityManager::class.java)
        val status = content.line("Default network · " + observe {
            AndroidVpnPosture.read(connectivity).description
        })
        val callback = object : ConnectivityManager.NetworkCallback() {
            private var current: Network? = null
            private var posture = AndroidVpnPosture.UNAVAILABLE
            private var blocked = false

            override fun onAvailable(network: Network) {
                current = network
                posture = AndroidVpnPosture.UNAVAILABLE
                blocked = false
                showStatus()
            }

            override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
                if (current != network) return
                posture = AndroidVpnPosture.fromCapabilities(capabilities)
                showStatus()
            }

            override fun onBlockedStatusChanged(network: Network, blocked: Boolean) {
                if (current != network) return
                this.blocked = blocked
                showStatus()
            }

            override fun onLost(network: Network) {
                if (current != network) return
                current = null
                posture = AndroidVpnPosture.UNAVAILABLE
                blocked = false
                showStatus()
            }

            private fun showStatus() {
                if (defaultNetworkCallback === this && isUnlocked()) {
                    val visible = if (blocked) AndroidVpnPosture.BLOCKED else posture
                    status.text = "Default network · ${visible.description}"
                }
            }
        }
        try {
            connectivity.registerDefaultNetworkCallback(callback, handler)
            defaultNetworkCallback = callback
        } catch (_: RuntimeException) {
            status.text = "Default network · Error · Android could not watch this network"
        }
    }

    private fun stopDefaultNetworkObservation() {
        val callback = defaultNetworkCallback ?: return
        defaultNetworkCallback = null
        getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(callback)
    }

    private fun showManagedPolicies() {
        runDashboardTask({ managedPolicies.read() }) { controls ->
            val content = dashboardScreen("Managed policy preview")
            content.line("Android reports the policies applied by this Watch-Dawg installation. " +
                "Verify device behavior before relying on these policies.")
            for ((control, blocked) in controls) {
                val action = if (blocked) "Clear restriction" else "Apply restriction"
                content.line("${control.label} · " + if (blocked) "Policy set" else "Policy clear")
                content.button("$action for ${control.label.lowercase()}") {
                    confirmManagedPolicy(control, blocked = !blocked, action = action)
                }
            }
            content.button("Review an app’s camera permission") {
                showManagedPermissionLookup(ManagedSentinelPolicies.AppPermission.CAMERA)
            }
            content.button("Review an app’s microphone permission") {
                showManagedPermissionLookup(ManagedSentinelPolicies.AppPermission.MICROPHONE)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                content.button("Review an app’s background location permission") {
                    showManagedPermissionLookup(ManagedSentinelPolicies.AppPermission.BACKGROUND_LOCATION)
                }
            }
            content.button("Review an app for containment") { showManagedContainmentLookup() }
            content.button("Return to dashboard") { showDashboard() }
        }
    }

    private fun showManagedContainmentLookup() {
        if (!isManagedPreview || !isUnlocked()) return
        val content = dashboardScreen("Managed GhostWatch preview")
        content.line("Choose an app you do not rely on for calls, messaging, navigation, or accessibility.")
        val input = EditText(this).apply {
            id = android.R.id.edit
            hint = "Android package name"
            setSingleLine()
        }
        content.addView(input)
        content.button("Review app suspension") {
            val name = input.text.toString().trim()
            if (OwnerAppBaseline.isPackageName(name)) showManagedContainment(name)
            else showMessage("Enter a valid Android package name.")
        }
        content.button("Return to Managed policies") { showManagedPolicies() }
    }

    private fun showManagedContainment(name: String) {
        runDashboardTask({ managedPolicies.readContainment(name) }) { policy ->
            val content = dashboardScreen("Managed GhostWatch preview")
            content.heading(policy.target.packageName)
            content.line("Android UID ${policy.target.uid}")
            content.line("Signer SHA-256\n${policy.target.signerFingerprints.joinToString("\n")}")
            content.line(if (policy.suspended) "Android reports app suspended" else "Android reports app available")
            if (policy.suspended || policy.available) {
                val suspend = !policy.suspended
                val action = if (suspend) "Suspend selected app" else "Resume selected app"
                content.button(action) {
                    val session = authorizedDashboardLease() ?: return@button
                    showProtectedDialog(AlertDialog.Builder(this)
                        .setTitle(action)
                        .setMessage(if (suspend) {
                            "Android will suspend ${policy.target.packageName}. Return here to resume it."
                        } else {
                            "Android will clear the suspension applied by this administrator."
                        })
                        .setPositiveButton("Confirm") { _, _ ->
                            if (authorizedDashboardLease() !== session) return@setPositiveButton
                            runDashboardTask({
                                managedPolicies.setContainment(policy, suspend) { authorizedDashboardLease() === session }
                            }) { showManagedContainment(name) }
                        }
                        .setNegativeButton("Cancel", null)
                        .create())
                }
            } else {
                content.line("Suspension unavailable · Android reports an excluded role or role information is unavailable.")
            }
            content.button("Record containment state") {
                val session = authorizedDashboardLease() ?: return@button
                runDashboardTask({
                    val observed = managedPolicies.readContainment(name)
                    check(observed.target == policy.target) { "The selected app identity changed" }
                    val posture = readPosture()
                    val state = if (observed.suspended) DeepSentinelEvidence.ContainmentObservation.SUSPENDED
                        else DeepSentinelEvidence.ContainmentObservation.AVAILABLE
                    DeepSentinelEvidence.append(applicationContext, posture, state) {
                        authorizedDashboardLease() === session
                    }
                }) { showMessage("Recorded containment observation ${it.sequence}") }
            }
            content.button("Review another app") { showManagedContainmentLookup() }
        }
    }

    private fun showManagedPermissionLookup(permission: ManagedSentinelPolicies.AppPermission) {
        if (!isManagedPreview || !isUnlocked()) return
        val content = dashboardScreen("Managed ${permission.module} preview")
        content.line("Enter the package name of a test app that declares ${permission.label} access. " +
            "Only select apps you do not rely on for calls, communications, navigation, or accessibility.")
        val input = EditText(this).apply {
            id = android.R.id.edit
            hint = "Android package name"
            setSingleLine()
        }
        content.addView(input)
        content.button("Review ${permission.label} permission") {
            val name = input.text.toString().trim()
            if (OwnerAppBaseline.isPackageName(name)) showManagedPermissionPolicy(name, permission)
            else showMessage("Enter a valid Android package name.")
        }
        content.button("Return to Managed policies") { showManagedPolicies() }
    }

    private fun showManagedPermissionPolicy(name: String, permission: ManagedSentinelPolicies.AppPermission) {
        runDashboardTask({ managedPolicies.readAppPermission(name, permission) }) { policy ->
            val content = dashboardScreen("Managed ${permission.module} preview")
            content.heading(policy.target.packageName)
            content.line("Android UID ${policy.target.uid}")
            content.line("Signer SHA-256\n${policy.target.signerFingerprints.joinToString("\n")}")
            content.line(if (policy.deniedByOwner) "Device-owner denial set" else "Device-owner denial clear")
            content.line(if (policy.effectiveGrant) "Android reports permission granted" else "Android reports permission denied")
            val denied = !policy.deniedByOwner
            if (denied && !policy.denialAvailable) {
                content.line("${permission.label.replaceFirstChar { it.uppercase() }} denial is unavailable for this app. Android may report an excluded role or lack role information.")
                content.button("Review another app") { showManagedPermissionLookup(permission) }
                return@runDashboardTask
            }
            val action = if (denied) "Deny ${permission.label} permission" else "Clear ${permission.label} denial"
            content.button(action) {
                val session = authorizedDashboardLease() ?: return@button
                val message = if (denied) "This Android policy revokes ${permission.label} permission for ${policy.target.packageName}."
                    else "This clears the device-owner policy for ${policy.target.packageName}. Android may still require the app to request permission again."
                showProtectedDialog(AlertDialog.Builder(this)
                    .setTitle(action)
                    .setMessage(message)
                    .setPositiveButton("Confirm") { _, _ ->
                        if (authorizedDashboardLease() !== session) return@setPositiveButton
                        runDashboardTask({
                            managedPolicies.setAppPermission(policy, denied) { authorizedDashboardLease() === session }
                        }) {
                            showManagedPermissionPolicy(name, permission)
                        }
                    }
                    .setNegativeButton("Cancel", null)
                    .create())
            }
            content.button("Review another app") { showManagedPermissionLookup(permission) }
        }
    }

    private fun confirmManagedPolicy(control: ManagedSentinelPolicies.Control, blocked: Boolean, action: String) {
        val session = authorizedDashboardLease() ?: return
        dismissEvidenceDialog()
        val dialog = AlertDialog.Builder(this)
            .setTitle("$action for ${control.label.lowercase()}?")
            .setMessage(if (blocked) {
                val impact = if (control == ManagedSentinelPolicies.Control.LOCATION_SHARING) {
                    "This Android user restriction can affect navigation and other location-dependent apps. "
                } else {
                    "This sets an Android device-owner policy. "
                }
                impact + "Return here with your Android credential to clear it."
            } else {
                "This clears the policy applied by Watch-Dawg."
            })
            .setPositiveButton(action) { _, _ ->
                if (authorizedDashboardLease() !== session) return@setPositiveButton
                runDashboardTask({
                    managedPolicies.set(control, blocked) { authorizedDashboardLease() === session }
                }) { showManagedPolicies() }
            }
            .setNegativeButton("Cancel", null)
            .create()
        showProtectedDialog(dialog)
    }

    private fun showAppIdentitySearch() {
        if (!isUnlocked()) return
        val content = dashboardScreen("App identity review")
        content.line("Compare Android's current UID and signing certificates with a baseline you saved on this device.")
        val input = EditText(this).apply {
            id = android.R.id.edit
            hint = "Android package name"
            setSingleLine()
        }
        content.addView(input)
        content.button("Look up app identity") {
            val name = input.text.toString().trim()
            if (OwnerAppBaseline.isPackageName(name)) showAppIdentity(name)
            else showMessage("Enter an Android package name from the permission review.")
        }
        content.button("View saved app baselines") { showSavedAppBaselines() }
        content.button("Return to dashboard") { showDashboard() }
    }

    private fun showSavedAppBaselines() {
        val store = OwnerAppBaseline(applicationContext)
        runDashboardTask({ store.savedPackages() }) { packages ->
            val content = dashboardScreen("Saved app baselines")
            if (packages.isEmpty()) content.line("No app baselines saved.")
            for (packageName in packages) content.button(packageName) { showAppIdentity(packageName) }
            content.button("Look up another app") { showAppIdentitySearch() }
        }
    }

    private fun showAppIdentity(packageName: String) {
        val store = OwnerAppBaseline(applicationContext)
        runDashboardTask({ store.read(packageName) }) { review ->
            val content = dashboardScreen("App identity review")
            content.heading(review.packageName)
            val identity = review.identity
            if (identity == null) {
                content.line("Unverified · Android did not report an installed app with this name.")
            } else {
                content.line("Android UID · ${identity.uid}")
                content.line("Signer SHA-256 · ${identity.fingerprints.joinToString("\n").ifEmpty { "Unavailable" }}")
                if (!identity.uniqueUid) content.line("Unverified · Android did not attribute this UID to one visible app.")
                val status = when (review.baseline) {
                    null -> "No baseline saved"
                    identity.reference() -> "Matches saved identity"
                    else -> "Identity differs from saved baseline"
                }
                content.line("Monitoring only · $status")
                if (identity.uniqueUid && identity.fingerprints.isNotEmpty() && review.baseline != identity.reference()) {
                    content.button("Save identity baseline") {
                        confirmBaselineChange(review.packageName, "Save identity baseline",
                            "Save the UID and signing certificates shown above?") {
                            store.save(review)
                        }
                    }
                }
            }
            if (review.baseline != null) content.button("Remove identity baseline") {
                confirmBaselineChange(review.packageName, "Remove identity baseline",
                    "Remove your saved reference for this package?") {
                    store.remove(review.packageName)
                }
            }
            content.button("View saved app baselines") { showSavedAppBaselines() }
            content.button("Look up another app") { showAppIdentitySearch() }
            content.button("Return to dashboard") { showDashboard() }
        }
    }

    private fun confirmBaselineChange(packageName: String, title: String, detail: String, change: () -> Unit) {
        if (!isUnlocked()) return
        dismissEvidenceDialog()
        showProtectedDialog(AlertDialog.Builder(this).setTitle(title).setMessage(detail)
            .setPositiveButton("Confirm") { _, _ -> runDashboardTask(change) { showAppIdentity(packageName) } }
            .setNegativeButton("Cancel", null).create())
    }

    private fun showSensorPermissions() {
        runDashboardTask({
            SensorReview(
                cameraPolicy = reportAdminRestriction {
                    getSystemService(DevicePolicyManager::class.java).getCameraDisabled(null)
                },
                locationRestriction = readLocationRestriction(),
                grants = readSensorGrants(),
            )
        }) { review ->
            val content = dashboardScreen("Sensor permission review")
            content.line("Monitoring only. Grants apply to packages visible to this Android user. " +
                "UIDs can be shared. Signer fingerprints identify certificates reported by Android. " +
                "Per-app live sensor attribution and enforcement are unavailable.")
            content.line("Android administrator camera policy · ${review.cameraPolicy}")
            val cameraAvailability = content.line("Camera availability · Unverified · Waiting for Android")
            startCameraAvailabilityObservation(cameraAvailability)
            content.line("Availability provides no app identity. An unavailable camera may be busy or inaccessible.")
            val audioActivity = content.line("Audio recording activity · Unverified · Waiting for Android")
            startAudioRecordingObservation(audioActivity)
            content.line("Android reports recording configurations without app identity or audio. Coverage can vary by device.")
            content.button("Review Android privacy settings") {
                openSettings(Settings.ACTION_PRIVACY_SETTINGS)
            }
            content.heading("Android location settings")
            val locationStatus = content.line(readLocationStatus())
            startLocationObservation(locationStatus)
            content.line("Location sharing restriction · ${review.locationRestriction}")
            content.line("Location grant changes are compared when you reopen this review.")
            content.button("Review location in Android Settings") {
                openSettings(Settings.ACTION_LOCATION_SOURCE_SETTINGS)
            }
            for (grant in review.grants) {
                content.heading(grant.label)
                content.line(grant.description).setTextIsSelectable(true)
                if (grant.location) {
                    val current = grant.visiblePackages
                    val previous = previousLocationGrants.remove(grant.label)
                    if (current != null) previousLocationGrants[grant.label] = current
                    if (previous != null && current != null && previous != current) {
                        content.line("Visible grant list changed since the previous review. " +
                            "${(current - previous).size} added, ${(previous - current).size} removed. " +
                            "Package visibility can affect this comparison.")
                    }
                }
            }
            content.button("Return to dashboard") { showDashboard() }
        }
    }

    private data class SensorReview(
        val cameraPolicy: String,
        val locationRestriction: String,
        val grants: List<SensorGrant>,
    )

    private data class SensorGrant(
        val label: String,
        val description: String,
        val location: Boolean = false,
        val visiblePackages: Set<String>? = null,
    )

    private fun startCameraAvailabilityObservation(status: TextView) {
        val manager = getSystemService(CameraManager::class.java)
        if (manager == null || !packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY)) {
            status.text = "Camera availability · Unsupported on this device"
            return
        }
        val reported = mutableMapOf<String, Boolean>()
        val callback = object : CameraManager.AvailabilityCallback() {
            override fun onCameraAvailable(cameraId: String) = update(cameraId, true)

            override fun onCameraUnavailable(cameraId: String) = update(cameraId, false)

            private fun update(cameraId: String, available: Boolean) {
                if (cameraAvailabilityCallback !== this || !status.isAttachedToWindow || !isUnlocked()) return
                reported[cameraId] = available
                val availableCount = reported.values.count { it }
                status.text = "Camera availability · Monitoring only · Android reports " +
                    "$availableCount available, ${reported.size - availableCount} unavailable"
            }
        }
        cameraAvailabilityCallback = callback
        try {
            manager.registerAvailabilityCallback(callback, handler)
        } catch (_: RuntimeException) {
            stopCameraAvailabilityObservation()
            status.text = "Camera availability · Error · Android observation unavailable"
        }
    }

    private fun stopCameraAvailabilityObservation() {
        val callback = cameraAvailabilityCallback ?: return
        cameraAvailabilityCallback = null
        runCatching { getSystemService(CameraManager::class.java)?.unregisterAvailabilityCallback(callback) }
    }

    private fun startAudioRecordingObservation(status: TextView) {
        val manager = getSystemService(AudioManager::class.java)
        if (manager == null || !packageManager.hasSystemFeature(PackageManager.FEATURE_MICROPHONE)) {
            status.text = "Audio recording activity · Unsupported on this device"
            return
        }
        fun report(count: Int): String =
            "Audio recording activity · Monitoring only · Android reports $count visible configurations"

        val callback = object : AudioManager.AudioRecordingCallback() {
            override fun onRecordingConfigChanged(configs: List<AudioRecordingConfiguration>) {
                if (audioRecordingCallback === this && status.isAttachedToWindow && isUnlocked()) {
                    status.text = report(configs.size)
                }
            }
        }
        audioRecordingCallback = callback
        try {
            manager.registerAudioRecordingCallback(callback, handler)
            status.text = manager.activeRecordingConfigurations?.let { report(it.size) }
                ?: "Audio recording activity · Unverified · Waiting for Android"
        } catch (_: RuntimeException) {
            stopAudioRecordingObservation()
            status.text = "Audio recording activity · Error · Android observation unavailable"
        }
    }

    private fun stopAudioRecordingObservation() {
        val callback = audioRecordingCallback ?: return
        audioRecordingCallback = null
        runCatching { getSystemService(AudioManager::class.java)?.unregisterAudioRecordingCallback(callback) }
    }

    private fun startLocationObservation(status: TextView) {
        if (Build.VERSION.SDK_INT < 28) return
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                if (intent.action != LocationManager.MODE_CHANGED_ACTION ||
                    locationReceiver !== this || !status.isAttachedToWindow || !isUnlocked()
                ) return
                status.text = readLocationStatus()
            }
        }
        val filter = IntentFilter(LocationManager.MODE_CHANGED_ACTION)
        try {
            if (Build.VERSION.SDK_INT >= 33) registerReceiver(receiver, filter, RECEIVER_NOT_EXPORTED)
            else registerReceiver(receiver, filter)
        } catch (_: SecurityException) {
            status.text = "${readLocationStatus()} · Error registering for live updates"
            return
        }
        locationReceiver = receiver
        status.text = readLocationStatus()
    }

    private fun stopLocationObservation() {
        val receiver = locationReceiver ?: return
        locationReceiver = null
        unregisterReceiver(receiver)
    }

    private fun readLocationStatus(): String {
        return if (Build.VERSION.SDK_INT >= 28) {
            observe {
                val manager = getSystemService(LocationManager::class.java)
                when (manager?.isLocationEnabled) {
                    true -> "Monitoring only · Android reports location enabled"
                    false -> "Monitoring only · Android reports location disabled"
                    null -> "Unverified · Android did not report the location service"
                }
            }
        } else {
            "Unsupported · Location status requires Android 9 or newer"
        }
    }

    private fun readLocationRestriction(): String = observe {
        val restrictions = getSystemService(UserManager::class.java)
        when (restrictions?.hasUserRestriction(UserManager.DISALLOW_SHARE_LOCATION)) {
            true -> "Monitoring only · Android reports restricted"
            false -> "Monitoring only · Android reports no user restriction"
            null -> "Unverified · Android did not report user restrictions"
        }
    }

    private fun readSensorGrants(): List<SensorGrant> {
        val permissions = linkedMapOf(
            "Camera" to Manifest.permission.CAMERA,
            "Microphone" to Manifest.permission.RECORD_AUDIO,
            "Approximate location" to Manifest.permission.ACCESS_COARSE_LOCATION,
            "Precise location" to Manifest.permission.ACCESS_FINE_LOCATION,
        )
        if (Build.VERSION.SDK_INT >= 29) {
            permissions["Background location"] = Manifest.permission.ACCESS_BACKGROUND_LOCATION
        }
        val result = permissions.map { (label, permission) ->
            val location = permission != Manifest.permission.CAMERA && permission != Manifest.permission.RECORD_AUDIO
            var visiblePackages: Set<String>? = null
            val description = observe {
                val packages = visiblePermissionPackages(permission)
                val formatted = describePermissionGrants(packages)
                if (location) visiblePackages = packages.mapTo(mutableSetOf()) { it.packageName }
                formatted
            }
            SensorGrant(label, description, location, visiblePackages)
        }
        return if (Build.VERSION.SDK_INT >= 29) result
        else result + SensorGrant("Background location", "Unsupported as a separate permission on this Android version")
    }

    private fun readVisiblePermissionGrants(permissions: Map<String, String>): List<Pair<String, String>> =
        permissions.map { (label, permission) -> label to observe { describePermissionGrants(visiblePermissionPackages(permission)) } }

    @Suppress("DEPRECATION")
    private fun visiblePermissionPackages(permission: String): List<PackageInfo> =
        packageManager.getPackagesHoldingPermissions(arrayOf(permission), SensorPackageIdentity.flags()).filter {
            packageManager.checkPermission(permission, it.packageName) == PackageManager.PERMISSION_GRANTED
        }

    private fun describePermissionGrants(packages: List<PackageInfo>): String = packages.sortedBy { it.packageName }
        .joinToString("\n\n", transform = SensorPackageIdentity::describe)
        .ifEmpty { "Android reports no visible packages with this grant." }

    private fun showRemoteAccessPosture() {
        if (!isUnlocked()) return
        val content = dashboardScreen("Remote-access posture")
        content.line("Monitoring only. Android reports these settings for the current user. " +
            "Services and administrators can support legitimate accessibility or management.")
        val review = GhostWatchReview()
        val combined = content.line("").apply { visibility = View.GONE }
        fun showCombinedReview() {
            combined.text = "Review suggested · Low severity. Android reported a newly enabled accessibility " +
                "service and ADB debugging being enabled within 20 seconds. Both can have legitimate uses."
            combined.visibility = View.VISIBLE
        }
        content.heading("Enabled accessibility services")
        val accessibility = content.line(readAccessibilityServiceSummary())
        if (Build.VERSION.SDK_INT >= 33) {
            val accessibilityChanges = content.line("").apply { visibility = View.GONE }
            startAccessibilityObservation(accessibility, accessibilityChanges) {
                if (review.serviceAdded(SystemClock.elapsedRealtime())) showCombinedReview()
            }
        }
        content.button("Review accessibility in Android Settings") {
            openSettings(Settings.ACTION_ACCESSIBILITY_SETTINGS)
        }
        content.heading("Active device administrators")
        content.line(observe {
            activeAdmins().map { it.flattenToShortString() }.sorted().joinToString("\n")
                .ifEmpty { "Android reports no active administrators." }
        })
        content.button("Open Android Security settings") {
            openSettings(Settings.ACTION_SECURITY_SETTINGS)
        }
        content.heading("Android screen protection settings")
        content.line("Administrator screen-capture policy · " + reportAdminRestriction {
            getSystemService(DevicePolicyManager::class.java).getScreenCaptureDisabled(null)
        })
        content.line("Presentation displays · " + observe {
            val displays = getSystemService(DisplayManager::class.java)
                ?: return@observe "Unverified · Android did not report the display service"
            val count = displays.getDisplays(DisplayManager.DISPLAY_CATEGORY_PRESENTATION).size
            "Monitoring only · $count available to Watch-Dawg. Availability does not confirm screen sharing."
        })
        val recording = content.line("Watch-Dawg recording visibility · Unsupported on this Android version")
        if (Build.VERSION.SDK_INT >= 35) observeScreenRecording(recording)
        content.button("Review display-over-other-apps access in Android Settings") {
            openSettings(Settings.ACTION_MANAGE_OVERLAY_PERMISSION)
        }
        content.heading("Debugging settings")
        val developerOptions = content.line("")
        val adb = content.line("")
        val changed = content.line("").apply { visibility = View.GONE }
        if (!observeDebuggingSettings(developerOptions, adb, changed) {
                if (review.adbEnabled(SystemClock.elapsedRealtime())) showCombinedReview()
            }) {
            content.line("Unverified · Android could not subscribe to live debugging settings")
        }
        content.line("Active debugging sessions · Unsupported")
        content.button("Review Developer options in Android Settings") {
            openSettings(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS)
        }
        content.button("Return to dashboard") { showDashboard() }
    }

    @TargetApi(35)
    private fun observeScreenRecording(label: TextView) {
        val callback = object : Consumer<Int> {
            override fun accept(state: Int) {
                if (screenRecordingCallback !== this || !label.isAttachedToWindow || !isUnlocked()) return
                updateRecordingVisible(label, state)
            }
        }
        screenRecordingCallback = callback
        try {
            updateRecordingVisible(label, windowManager.addScreenRecordingCallback(mainExecutor, callback))
        } catch (_: RuntimeException) {
            stopScreenRecordingObservation()
            label.text = "Watch-Dawg recording visibility · Error · Android observation unavailable"
        }
    }

    @TargetApi(35)
    private fun updateRecordingVisible(label: TextView, state: Int) {
        watchDawgVisibleInRecording = state == WindowManager.SCREEN_RECORDING_STATE_VISIBLE
        label.text = screenRecordingStatus(state)
        vpnTrafficLabel?.let { it.text = vpnTrafficText() }
    }

    @TargetApi(35)
    private fun screenRecordingStatus(state: Int): String = when (state) {
        WindowManager.SCREEN_RECORDING_STATE_VISIBLE ->
            "Watch-Dawg recording visibility · Monitoring only · Android reports Watch-Dawg visible in a recording"
        WindowManager.SCREEN_RECORDING_STATE_NOT_VISIBLE ->
            "Watch-Dawg recording visibility · Monitoring only · No visibility reported"
        else -> "Watch-Dawg recording visibility · Unverified · Unknown Android state"
    }

    private fun stopScreenRecordingObservation() {
        watchDawgVisibleInRecording = false
        val callback = screenRecordingCallback ?: return
        screenRecordingCallback = null
        if (Build.VERSION.SDK_INT >= 35) runCatching { windowManager.removeScreenRecordingCallback(callback) }
    }

    private fun showCommunicationPosture() {
        runDashboardTask({
            val grants = readVisiblePermissionGrants(
                linkedMapOf(
                    "Read SMS permission" to Manifest.permission.READ_SMS,
                    "Receive SMS permission" to Manifest.permission.RECEIVE_SMS,
                    "Send SMS permission" to Manifest.permission.SEND_SMS,
                ),
            )
            grants to readNotificationListenerDeclarations()
        }) { (grants, listeners) ->
            val content = dashboardScreen("Communication posture")
            content.line("Monitoring only. Android reports default apps and permission grants for visible " +
                "packages in this user. This review reads no calls or messages.")
            val telecom = getSystemService(TelecomManager::class.java)
            val defaultPhone = runCatching { telecom?.defaultDialerPackage }
            val messaging = runCatching { Telephony.Sms.getDefaultSmsPackage(this) }
            fun describeRole(role: Result<String?>) =
                role.fold({ it ?: "Unverified · Android did not report a default" }, { "Error · Android role unavailable" })
            content.line("Default phone app · ${describeRole(defaultPhone)}")
            content.line("System phone app · " + observe {
                telecom?.systemDialerPackage ?: "Unverified · Not reported"
            })
            content.line("Messaging app · ${describeRole(messaging)}")
            val currentRoles = SignalGuardRoles(defaultPhone.getOrNull(), messaging.getOrNull())
            val changedRoles = currentRoles.changesSince(previousCommunicationRoles)
            val rolesObservedAt = SystemClock.elapsedRealtime()
            previousCommunicationRoles = currentRoles
            if (changedRoles.isNotEmpty()) {
                val roleNames = changedRoles.joinToString(" and ") { it.label }
                content.line("Android reports a different default app for $roleNames since the previous review.")
            }
            grants.forEach { (label, result) ->
                content.heading(label)
                content.line(result)
            }
            content.heading("SIM subscriptions")
            val initialSubscriptions = readSubscriptionPosture()
            val subscriptionStatus = content.line(initialSubscriptions.description)
            val review = content.line("").apply { visibility = View.GONE }
            showCommunicationReview(review, changedRoles, initialSubscriptions.change, rolesObservedAt)
            observeSubscriptionChanges(subscriptionStatus, content, review, changedRoles, rolesObservedAt)
            if (packageManager.hasSystemFeature(PackageManager.FEATURE_TELEPHONY)) {
                if (checkSelfPermission(Manifest.permission.READ_PHONE_STATE) != PackageManager.PERMISSION_GRANTED) {
                    content.button("Allow SIM subscription review") {
                        if (isUnlocked()) requestPermissions(arrayOf(Manifest.permission.READ_PHONE_STATE), SIM_REVIEW)
                    }
                }
                content.button("Open Android mobile network settings") {
                    openSettings(Settings.ACTION_DATA_ROAMING_SETTINGS)
                }
            }
            content.button("Review default apps in Android Settings") {
                openSettings(Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS)
            }
            content.heading("Notification listener declarations")
            content.line(listeners)
            content.line("Review actual notification access grants in Android Settings.")
            content.button("Review notification access in Android Settings") {
                openSettings(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)
            }
            content.line("Carrier forwarding, linked devices and independent modem activity · Unsupported")
            content.button("Return to dashboard") { showDashboard() }
        }
    }

    @Suppress("DEPRECATION")
    private fun readNotificationListenerDeclarations(): String = observe {
        val intent = Intent(NotificationListenerService.SERVICE_INTERFACE)
        packageManager.queryIntentServices(intent, 0)
            .mapNotNull { result ->
                val service = result.serviceInfo ?: return@mapNotNull null
                if (service.permission != Manifest.permission.BIND_NOTIFICATION_LISTENER_SERVICE) {
                    return@mapNotNull null
                }
                ComponentName(service.packageName, service.name).flattenToShortString()
            }
            .distinct()
            .sorted()
            .joinToString("\n")
            .ifEmpty { "Android reports no visible enabled apps declaring a notification listener service." }
    }

    private fun showCommunicationReview(label: TextView, changedRoles: Set<SignalGuardRoles.Role>,
        subscriptionChange: SignalGuardSubscriptions.Change?, rolesObservedAt: Long) {
        val message = SignalGuardRoles.reviewMessage(
            changedRoles, subscriptionChange, rolesObservedAt, SystemClock.elapsedRealtime()
        ) ?: return
        label.text = message
        label.visibility = View.VISIBLE
    }

    @Suppress("DEPRECATION")
    private fun observeSubscriptionChanges(label: TextView, content: LinearLayout, review: TextView,
        changedRoles: Set<SignalGuardRoles.Role>, rolesObservedAt: Long) {
        if (!packageManager.hasSystemFeature(PackageManager.FEATURE_TELEPHONY) ||
            checkSelfPermission(Manifest.permission.READ_PHONE_STATE) != PackageManager.PERMISSION_GRANTED
        ) return
        val manager = getSystemService(SubscriptionManager::class.java) ?: return
        val listener = object : SubscriptionManager.OnSubscriptionsChangedListener() {
            override fun onSubscriptionsChanged() {
                if (subscriptionObservation?.second !== this || !isUnlocked() || !label.isAttachedToWindow) return
                val updated = readSubscriptionPosture()
                // The initial listener callback can repeat the just-rendered snapshot.
                if (updated.description != label.text.toString().substringBefore('\n')) label.text = updated.description
                showCommunicationReview(review, changedRoles, updated.change, rolesObservedAt)
            }
        }
        subscriptionObservation = manager to listener
        val registered = runCatching {
            if (Build.VERSION.SDK_INT >= 30) manager.addOnSubscriptionsChangedListener(mainExecutor, listener)
            else manager.addOnSubscriptionsChangedListener(listener)
        }.isSuccess
        if (!registered) {
            stopSubscriptionObservation()
            content.line("Unverified · Android could not subscribe to live updates")
        }
    }

    private fun stopSubscriptionObservation() {
        val (manager, listener) = subscriptionObservation ?: return
        subscriptionObservation = null
        runCatching { manager.removeOnSubscriptionsChangedListener(listener) }
    }

    private data class SubscriptionReading(
        val description: String,
        val change: SignalGuardSubscriptions.Change? = null,
    )

    private fun readSubscriptionPosture(): SubscriptionReading {
        val previous = previousSubscriptions
        previousSubscriptions = null
        if (!packageManager.hasSystemFeature(PackageManager.FEATURE_TELEPHONY)) {
            return SubscriptionReading("Unsupported · Android does not report telephony support")
        }
        if (checkSelfPermission(Manifest.permission.READ_PHONE_STATE) != PackageManager.PERMISSION_GRANTED) {
            return SubscriptionReading("Disabled · Allow phone state access to review active SIM counts")
        }
        return try {
            val subscriptions = getSystemService(SubscriptionManager::class.java)?.activeSubscriptionInfoList
                ?: return SubscriptionReading("Unverified · Android did not report subscriptions")
            val embedded = if (Build.VERSION.SDK_INT >= 28) subscriptions.count { it.isEmbedded } else null
            val assignments = subscriptions.map {
                SignalGuardSubscriptions.Assignment(it.subscriptionId, it.simSlotIndex)
            }.toSet().takeIf { values ->
                values.size == subscriptions.size && values.all { it.subscriptionId >= 0 && it.slot >= 0 }
            }
            val current = SignalGuardSubscriptions(subscriptions.size, embedded, assignments)
            previousSubscriptions = current
            SubscriptionReading(current.describe(previous), current.changeSince(previous))
        } catch (_: SecurityException) {
            SubscriptionReading("Error · Android denied access")
        }
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == SIM_REVIEW && isUnlocked()) showCommunicationPosture()
    }

    private fun reportAdminRestriction(read: () -> Boolean) = observe {
        if (read()) "Monitoring only · Android reports disabled by policy"
        else "Monitoring only · Android reports no administrator restriction"
    }

    private fun observeDebuggingSettings(
        developerOptions: TextView, adb: TextView, changed: TextView, onAdbEnabled: () -> Unit,
    ): Boolean {
        fun readSetting(name: String): GhostWatchDebugging.State = try {
            GhostWatchDebugging.parse(Settings.Global.getString(contentResolver, name))
        } catch (_: SecurityException) {
            GhostWatchDebugging.State.ERROR
        }

        fun refresh(live: Boolean) {
            val current = GhostWatchDebugging(
                readSetting(Settings.Global.DEVELOPMENT_SETTINGS_ENABLED),
                readSetting(Settings.Global.ADB_ENABLED),
            )
            developerOptions.text = "Developer options · ${current.developerOptions.label}"
            adb.text = "ADB debugging setting · ${current.adb.label}"
            val previous = previousDebugging
            val changes = current.changedSettings(previous)
            if (live && previous?.adb == GhostWatchDebugging.State.DISABLED &&
                current.adb == GhostWatchDebugging.State.ENABLED
            ) onAdbEnabled()
            previousDebugging = current
            if (changes.isNotEmpty()) {
                changed.text = "Android reported a change to ${changes.joinToString(" and ")}."
                changed.visibility = View.VISIBLE
            }
        }

        val observer = object : ContentObserver(handler) {
            override fun onChange(selfChange: Boolean) {
                if (debuggingObserver !== this || !developerOptions.isAttachedToWindow || !isUnlocked()) return
                refresh(live = true)
            }
        }
        debuggingObserver = observer
        val registered = runCatching {
            for (setting in listOf(Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, Settings.Global.ADB_ENABLED)) {
                contentResolver.registerContentObserver(Settings.Global.getUriFor(setting), false, observer)
            }
        }.isSuccess
        if (!registered) stopDebuggingObservation()
        refresh(live = false)
        return registered
    }

    private fun stopDebuggingObservation() {
        val observer = debuggingObserver ?: return
        debuggingObserver = null
        runCatching { contentResolver.unregisterContentObserver(observer) }
    }

    private fun readAccessibilityServiceSummary(): String = observe {
        describeAccessibilityServices(enabledAccessibilityServices())
    }

    private fun describeAccessibilityServices(services: List<AccessibilityServiceInfo>): String =
        services.sortedBy { it.id }.joinToString("\n\n") { service ->
            val capabilities = mutableListOf<String>()
            if (service.capabilities and AccessibilityServiceInfo.CAPABILITY_CAN_RETRIEVE_WINDOW_CONTENT != 0) {
                capabilities.add("Can retrieve window content")
            }
            if (service.capabilities and AccessibilityServiceInfo.CAPABILITY_CAN_PERFORM_GESTURES != 0) {
                capabilities.add("Can perform gestures")
            }
            listOf(service.id).plus(capabilities).joinToString("\n")
        }.ifEmpty { "Android reports no enabled services." }

    @TargetApi(33)
    private fun startAccessibilityObservation(summary: TextView, changes: TextView, onServiceAdded: () -> Unit) {
        val manager = getSystemService(AccessibilityManager::class.java) ?: return
        var previous: Set<String>? = null
        fun refresh() {
            val services = runCatching { enabledAccessibilityServices() }.getOrNull()
            if (services == null) {
                summary.text = "Error · Accessibility service inventory unavailable"
                changes.visibility = View.GONE
                previous = null
                return
            }
            summary.text = describeAccessibilityServices(services)
            val current = services.mapTo(mutableSetOf()) { it.id }
            val before = previous
            if (before != null && current != before) {
                val added = (current - before).size
                if (added > 0) onServiceAdded()
                changes.text = "Android-reported service changes · $added added, " +
                    "${(before - current).size} removed"
                changes.visibility = View.VISIBLE
            }
            previous = current
        }
        val listener = AccessibilityManager.AccessibilityServicesStateChangeListener {
            if (removeAccessibilityObserver != null && summary.isAttachedToWindow && isUnlocked()) refresh()
        }
        try {
            manager.addAccessibilityServicesStateChangeListener(mainExecutor, listener)
        } catch (_: SecurityException) {
            summary.append("\nError registering for live accessibility updates.")
            return
        }
        removeAccessibilityObserver = { manager.removeAccessibilityServicesStateChangeListener(listener) }
        refresh()
    }

    private fun stopAccessibilityObservation() {
        val remove = removeAccessibilityObserver ?: return
        removeAccessibilityObserver = null
        remove()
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

    private fun chooseRetention() {
        val session = authorizedDashboardLease() ?: return
        AlertDialog.Builder(this)
            .setTitle("Maximum retained records")
            .setItems(arrayOf("16", "32", "128")) { _, index ->
                val limit = intArrayOf(16, 32, DeepSentinelEvidence.MAX_RECORDS)[index]
                AlertDialog.Builder(this)
                    .setTitle("Keep up to $limit records?")
                    .setMessage("Reducing retention permanently removes older records from this device.")
                    .setPositiveButton("Apply") { _, _ ->
                        if (authorizedDashboardLease() !== session) return@setPositiveButton
                        runDashboardTask({
                            DeepSentinelEvidence.retain(applicationContext, limit) {
                                authorizedDashboardLease() === session
                            }
                        }) { dismissEvidenceDialog(); showDashboard() }
                    }
                    .setNegativeButton("Cancel", null)
                    .create().also(::showProtectedDialog)
            }
            .setNegativeButton("Cancel", null)
            .create().also(::showProtectedDialog)
    }

    private fun protectWindow(window: Window) {
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        if (Build.VERSION.SDK_INT >= 31) window.setHideOverlayWindows(true)
    }

    private fun showProtectedDialog(dialog: AlertDialog) {
        dialog.window?.let(::protectWindow)
        dialog.show()
        dialog.getButton(AlertDialog.BUTTON_POSITIVE)?.filterTouchesWhenObscured = true
        evidenceDialog = dialog
    }

    private fun dismissEvidenceDialog() {
        evidenceDialog?.dismiss()
        evidenceDialog = null
    }

    private fun showHistory(records: List<DeepSentinelEvidence.Record>) {
        val visible = records.takeLast(10)
        val reviews = SentinelPostureReview.accessReviews(visible)
        val lines = visible.asReversed().joinToString("\n\n") { record ->
            val posture = record.posture
            val credential = if (posture.credentialConfigured) "configured" else "absent"
            val review = reviews[record.sequence]?.let { previous ->
                "\nReview suggested · Low severity. Android reported higher counts of both administrators " +
                    "and accessibility services than in #$previous. Legitimate settings changes can explain this."
            }.orEmpty()
            "#${record.sequence} · ${Instant.ofEpochMilli(record.recordedAtMillis)}\n" +
                "Credential $credential · ${posture.accessibilityServices} accessibility services · " +
                "${posture.deviceAdmins} administrators" +
                record.containment?.let { "\n${it.label}" }.orEmpty() + review
        }
        val dialog = AlertDialog.Builder(this)
            .setTitle("Recent verified evidence")
            .setMessage(lines.ifEmpty { "No posture records yet." })
            .setPositiveButton("Close", null)
            .setNeutralButton("Lock dashboard") { _, _ -> lockDashboard() }
            .create()
        showProtectedDialog(dialog)
    }

    private fun <T> runDashboardTask(
        task: () -> T,
        discard: (T) -> Unit = {},
        finish: (T) -> Unit,
    ) {
        if (dashboardTaskInProgress) return
        val session = authorizedDashboardLease() ?: return
        dashboardTaskInProgress = true
        dashboardExecutor.execute {
            val result = runCatching {
                check(authorizedDashboardLease() === session)
                task()
            }
            runOnUiThread {
                dashboardTaskInProgress = false
                if (isDestroyed || authorizedDashboardLease() !== session) {
                    result.onSuccess(discard)
                    return@runOnUiThread
                }
                result.fold(finish) { showMessage("Operation failed. Refresh and try again.") }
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
        val lease = if (pendingExport == null && isUnlocked()) gateKeeper.authorizeExport() else null
        if (lease == null) {
            bytes.fill(0)
            return
        }
        pendingExport = PendingExport(bytes, lease)
        try {
            startActivityForResult(intent, EXPORT_EVIDENCE)
        } catch (_: ActivityNotFoundException) {
            discardPendingExport()
            showMessage("No Android file provider is available.")
        } catch (_: SecurityException) {
            discardPendingExport()
            showMessage("Android denied access to the export picker.")
        }
    }

    private fun discardPendingExport() {
        pendingExport?.let {
            gateKeeper.cancelExport(it.lease)
            it.bytes.fill(0)
        }
        pendingExport = null
    }

    private fun saveExport(export: PendingExport, destination: Uri) {
        if (destination.scheme != "content") {
            gateKeeper.cancelExport(export.lease)
            export.bytes.fill(0)
            showMessage("Export expired or destination unavailable. Unlock and try again.")
            return
        }
        val resolver = contentResolver
        dashboardExecutor.execute {
            val result = runCatching {
                gateKeeper.writeExport(export.lease, export.bytes, ::isDeadboltActive) {
                    resolver.openOutputStream(destination, "wt")
                }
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
            lockDashboard()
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

    private fun LinearLayout.line(label: String) = TextView(this@DeepSentinelActivity).apply {
        text = label
        textSize = 16f
        setPadding(0, 0, 0, dp(12))
    }.also { addView(it) }

    private fun LinearLayout.button(label: String, action: () -> Unit) =
        Button(this@DeepSentinelActivity).apply {
            text = label
            filterTouchesWhenObscured = true
            setOnClickListener { action() }
        }.also { addView(it) }

    private fun dp(value: Int) = (resources.displayMetrics.density * value + 0.5f).toInt()

    internal companion object {
        private const val SIM_REVIEW = 3653
        private const val NETGUARD_CONSENT = 5311
        internal fun deadboltActive(context: Context): Boolean = deadboltWriteUncertain ||
            runCatching {
                val activityName = DeepSentinelActivity::class.java.name.removePrefix("${context.packageName}.")
                context.getSharedPreferences(activityName, MODE_PRIVATE).getBoolean(DEADBOLT_ACTIVE, false)
            }.getOrDefault(true)

        private const val DEADBOLT_ACTIVE = "deep_sentinel_deadbolt_active"
        @Volatile private var deadboltWriteUncertain = false
        @Volatile private var deadboltRevision = Any()
        private val dashboardExecutor = Executors.newSingleThreadExecutor()
        private const val EXPORT_EVIDENCE = 2
        const val CONFIRM_CREDENTIAL = 1
    }
}
