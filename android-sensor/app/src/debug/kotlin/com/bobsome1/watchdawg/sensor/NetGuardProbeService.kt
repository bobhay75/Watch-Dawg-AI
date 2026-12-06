package com.bobsome1.watchdawg.sensor

import android.app.KeyguardManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.Process
import android.os.SystemClock
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd

/** Debug-only, app-scoped decision probe. Even an allowed fixture packet is discarded. */
class NetGuardProbeService : VpnService() {
    @Volatile private var tunnel: ParcelFileDescriptor? = null
    private var reader: Thread? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == STOP || Build.HARDWARE !in setOf("ranchu", "goldfish")) {
            stopProbe()
            stopSelf(startId)
            return START_NOT_STICKY
        }
        if (tunnel != null) return START_NOT_STICKY

        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(CHANNEL, "NetGuard authorization test", NotificationManager.IMPORTANCE_LOW),
        )
        startForeground(1, Notification.Builder(this, CHANNEL)
            .setContentTitle("NetGuard authorization test")
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .build())
        val connectivity = getSystemService(ConnectivityManager::class.java)
        val keyguard = getSystemService(KeyguardManager::class.java)
        val identity = AndroidNetGuardIdentitySource(connectivity, packageManager)
        val policy = NetGuardPolicy(SystemClock::elapsedRealtime)
        try {
            val ownApp = checkNotNull(identity.identityForUid(Process.myUid()))
            policy.replaceRules(listOf(
                NetGuardRule(ownApp, NetGuardDestination(4, IPV4, 17, ALLOWED_PORT), allowInBackground = true),
                NetGuardRule(ownApp, NetGuardDestination(6, IPV6, 17, ALLOWED_PORT), allowInBackground = true),
            ))
            val descriptor = checkNotNull(Builder()
                .setSession("NetGuard authorization test")
                .setMtu(1500)
                .addAddress("198.18.0.1", 32)
                .addAddress("fd00::1", 128)
                .addAllowedApplication(packageName)
                .addRoute(IPV4, 32)
                .addRoute(IPV6, 128)
                .establish())
            tunnel = descriptor
            val gate = NetGuardPacketGate(identity, policy,
                isVpnReady = {
                    val active = connectivity.activeNetwork
                    tunnel === descriptor && active != null &&
                        connectivity.getNetworkCapabilities(active)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
                },
                isDeviceUnlocked = { !keyguard.isDeviceLocked },
                isForeground = { false }, // The test rule explicitly permits background traffic.
            )
            reader = Thread({ readPackets(descriptor, gate) }, "netguard-authorization-test").also { it.start() }
        } catch (_: Exception) {
            stopProbe()
            stopSelf(startId)
        }
        return START_NOT_STICKY
    }

    private fun readPackets(descriptor: ParcelFileDescriptor, gate: NetGuardPacketGate) {
        val frame = ByteArray(1500)
        val poll = StructPollfd().apply {
            fd = descriptor.fileDescriptor
            events = OsConstants.POLLIN.toShort()
        }
        try {
            while (tunnel === descriptor) {
                if (Os.poll(arrayOf(poll), 250) == 0) continue
                if (tunnel !== descriptor) return
                if (poll.revents.toInt() and OsConstants.POLLIN == 0) break
                val length = Os.read(poll.fd, frame, 0, frame.size)
                if (length > 0) lastDecision = gate.inspect(frame, length).reason.name
            }
        } catch (_: Exception) {
            // Descriptor closure and I/O failures end the debug probe.
        } finally {
            frame.fill(0)
            if (tunnel === descriptor) stopSelf()
        }
    }

    private fun stopProbe() {
        val descriptor = tunnel
        tunnel = null
        runCatching { descriptor?.close() }
        val stopped = reader
        reader = null
        if (stopped != null && stopped !== Thread.currentThread()) {
            try {
                stopped.join(1000)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    override fun onRevoke() {
        stopProbe()
        stopSelf()
    }

    override fun onDestroy() {
        stopProbe()
        super.onDestroy()
    }

    companion object {
        const val STOP = "com.bobsome1.watchdawg.sensor.STOP_NETGUARD_PROBE"
        const val IPV4 = "198.51.100.7"
        const val IPV6 = "2001:db8::7"
        const val ALLOWED_PORT = 5300
        private const val CHANNEL = "netguard-authorization-test"
        @JvmField @Volatile var lastDecision: String? = null
    }
}
