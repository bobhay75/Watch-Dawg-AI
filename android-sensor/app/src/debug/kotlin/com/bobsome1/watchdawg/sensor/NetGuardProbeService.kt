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
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketException
import java.net.SocketTimeoutException
import java.nio.ByteBuffer

/** Debug-only probe that can send fixed synthetic test bytes to the emulator host. */
class NetGuardProbeService : VpnService() {
    @Volatile private var tunnel: ParcelFileDescriptor? = null
    private var reader: Thread? = null
    private var policy: NetGuardPolicy? = null
    private var decisionOnlyRules = emptyList<NetGuardRule>()
    private val relayLock = Any()
    private var relayEnabled = false
    private var outbound: DatagramSocket? = null
    private var flow: Pair<String, Int>? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == STOP || Build.HARDWARE !in setOf("ranchu", "goldfish")) {
            stopProbe()
            stopSelf(startId)
            return START_NOT_STICKY
        }
        if (intent?.action == REVOKE_RELAY) {
            closeRelay()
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
            this.policy = policy
            val ownApp = checkNotNull(identity.identityForUid(Process.myUid()))
            decisionOnlyRules = listOf(
                NetGuardRule(ownApp, NetGuardDestination(4, IPV4, 17, ALLOWED_PORT), allowInBackground = true),
                NetGuardRule(ownApp, NetGuardDestination(6, IPV6, 17, ALLOWED_PORT), allowInBackground = true),
            )
            policy.replaceRules(decisionOnlyRules +
                NetGuardRule(ownApp, NetGuardDestination(4, RELAY_HOST, 17, RELAY_PORT), allowInBackground = true),
            )
            val descriptor = checkNotNull(Builder()
                .setSession("NetGuard authorization test")
                .setMtu(1500)
                .addAddress("198.18.0.1", 32)
                .addAddress("fd00::1", 128)
                .addAllowedApplication(packageName)
                .addRoute(IPV4, 32)
                .addRoute(IPV6, 128)
                .addRoute(RELAY_HOST, 32)
                .establish())
            tunnel = descriptor
            synchronized(relayLock) {
                relayEnabled = true
                relaySent = false
                relayRevoked = false
            }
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
                if (length <= 0) continue
                val decision = gate.inspect(frame, length)
                lastDecision = decision.reason.name
                if (decision.allowed) relayProbe(descriptor, gate, frame, length)
            }
        } catch (_: Exception) {
            // Descriptor closure and I/O failures end the debug probe.
        } finally {
            frame.fill(0)
            if (tunnel === descriptor) stopSelf()
        }
    }

    private fun relayProbe(descriptor: ParcelFileDescriptor, gate: NetGuardPacketGate, frame: ByteArray, length: Int) {
        val packet = IpPacketParser.parse(frame, length, strict = true) ?: return
        if (packet.ipVersion != 4 || packet.protocolNumber != 17 ||
            packet.destinationAddress != RELAY_HOST || packet.destinationPort != RELAY_PORT
        ) return
        val local = packet.sourceAddress to (packet.sourcePort ?: return)
        val payload = frame.copyOfRange(28, length)
        if (!payload.contentEquals(ALLOWED_PROBE) && !payload.contentEquals(REVOKED_PROBE)) return
        val socket = synchronized(relayLock) {
            if (!relayEnabled || (flow != null && flow != local)) return
            val protectedSocket = outbound ?: DatagramSocket().also {
                try {
                    check(protect(it)) { "Could not protect fixture socket" }
                    it.connect(InetAddress.getByAddress(byteArrayOf(10, 0, 2, 2)), RELAY_PORT)
                    it.soTimeout = 350
                } catch (error: Exception) {
                    it.close()
                    throw error
                }
                outbound = it
                flow = local
            }
            protectedSocket.send(DatagramPacket(payload, payload.size))
            relaySent = true
            protectedSocket
        }
        val reply = DatagramPacket(ByteArray(64), 64)
        try {
            socket.receive(reply)
        } catch (_: SocketTimeoutException) {
            return
        } catch (error: SocketException) {
            if (socket.isClosed) return
            throw error
        }
        if (!RETURN_PROBE.contentEquals(reply.data.copyOf(reply.length))) return

        synchronized(relayLock) {
            if (!relayEnabled || tunnel !== descriptor || outbound !== socket ||
                !gate.inspect(frame, length).allowed
            ) return
            val response = buildIpv4Reply(frame, RETURN_PROBE)
            check(Os.write(descriptor.fileDescriptor, response, 0, response.size) == response.size)
        }
    }

    private fun buildIpv4Reply(request: ByteArray, payload: ByteArray): ByteArray {
        val udpLength = 8 + payload.size
        val frame = ByteBuffer.allocate(20 + udpLength)
        frame.put(0x45).put(0).putShort(frame.capacity().toShort())
        frame.putShort(0).putShort(0x4000).put(64).put(17).putShort(0)
        frame.put(request, 16, 4).put(request, 12, 4)
        frame.put(request, 22, 2).put(request, 20, 2).putShort(udpLength.toShort()).putShort(0).put(payload)
        val bytes = frame.array()
        frame.putShort(10, checksum(bytes, 0, 20, 0).toShort())
        val pseudoSum = checksum(bytes, 12, 8, 17 + udpLength).inv() and 0xffff
        val udpChecksum = checksum(bytes, 20, udpLength, pseudoSum)
        frame.putShort(26, (if (udpChecksum == 0) 0xffff else udpChecksum).toShort())
        return bytes
    }

    private fun checksum(bytes: ByteArray, offset: Int, length: Int, initial: Int): Int {
        var sum = initial
        for (index in 0 until length) {
            sum += (bytes[offset + index].toInt() and 0xff) shl (if (index % 2 == 0) 8 else 0)
        }
        while (sum ushr 16 != 0) sum = (sum and 0xffff) + (sum ushr 16)
        return sum.inv() and 0xffff
    }

    private fun closeRelay() {
        synchronized(relayLock) {
            relayEnabled = false
            policy?.replaceRules(decisionOnlyRules)
            outbound?.close()
            outbound = null
            flow = null
            relayRevoked = true
        }
    }

    private fun stopProbe() {
        val descriptor = tunnel
        tunnel = null
        closeRelay()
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
        const val REVOKE_RELAY = "com.bobsome1.watchdawg.sensor.REVOKE_NETGUARD_RELAY"
        const val IPV4 = "198.51.100.7"
        const val IPV6 = "2001:db8::7"
        const val ALLOWED_PORT = 5300
        const val RELAY_HOST = "10.0.2.2"
        const val RELAY_PORT = 51883
        private const val CHANNEL = "netguard-authorization-test"
        private val ALLOWED_PROBE = "NETGUARD-FORWARDED".encodeToByteArray()
        private val REVOKED_PROBE = "NETGUARD-REVOKED".encodeToByteArray()
        private val RETURN_PROBE = "NETGUARD-RETURN".encodeToByteArray()
        @JvmField @Volatile var lastDecision: String? = null
        @JvmField @Volatile var relaySent = false
        @JvmField @Volatile var relayRevoked = false
    }
}
