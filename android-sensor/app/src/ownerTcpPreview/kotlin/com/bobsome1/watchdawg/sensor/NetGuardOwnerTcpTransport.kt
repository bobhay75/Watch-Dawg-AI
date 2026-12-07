package com.bobsome1.watchdawg.sensor

import android.net.ConnectivityManager
import android.net.Network
import android.net.VpnService
import android.os.SystemClock
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import com.bobsome1.watchdawg.netguard.AuthenticatedSocksPeer
import com.bobsome1.watchdawg.netguard.NativeNetGuardTunnel
import com.bobsome1.watchdawg.netguard.NetGuardTcpTestExchange
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.SecureRandom
import java.util.Base64

/** One native synthetic TCP exchange within an already authorized Watch-Dawg VPN session. */
internal class NetGuardOwnerTcpTransport(
    private val service: VpnService,
    private val connectivity: ConnectivityManager,
    private val network: Network,
    private val gate: NetGuardPacketGate,
    private val destination: NetGuardDestination,
    private val deadline: Long,
) : NetGuardTcpPreviewTransport {
    private val address = checkNotNull(NetGuardIpLiteral.parse(destination.address, destination.ipVersion))
    private val peer = InetSocketAddress(address, destination.port)
    private val entropy = ByteArray(24).also(SecureRandom()::nextBytes)
    private val password = Base64.getUrlEncoder().withoutPadding().encode(entropy).also { entropy.fill(0) }
    private val listener = ServerSocket(0, 1, InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)))
    private val worker = try {
        check(deadline > SystemClock.elapsedRealtime())
        NativeNetGuardTunnel.start(service.cacheDir, listener.localPort, password)
    } catch (failure: Exception) {
        password.fill(0)
        runCatching { listener.close() }
        throw failure
    } catch (failure: LinkageError) {
        password.fill(0)
        runCatching { listener.close() }
        throw IOException("Native TCP worker unavailable", failure)
    }
    @Volatile private var opening: NetGuardFlowKey? = null
    private var openingSequence: Int? = null
    @Volatile private var closed = false
    @Volatile private var finished = false
    private var control: Socket? = null
    private var upstream: Socket? = null

    init {
        Thread(::relay, "NetGuard-owner-TCP").start()
    }

    private fun active() = !closed && !finished && SystemClock.elapsedRealtime() < deadline

    @Synchronized
    override fun offer(assessment: NetGuardPacketAssessment, frame: ByteArray, length: Int) {
        val flow = assessment.flow ?: return
        if (!active() || flow.tuple.remote != destination || !gate.mayRelayTcp(flow, peer)) return
        val sequence = assessment.tcpOpeningSequence
        if (opening == null) {
            if (sequence == null) return
            openingSequence = sequence
            opening = flow
        }
        if (opening != flow || (sequence != null && sequence != openingSequence)) return
        try {
            if (Os.write(worker.packetEndpoint(), frame, 0, length) != length) {
                throw IOException("Incomplete native TCP packet")
            }
        } catch (error: ErrnoException) {
            if (error.errno != OsConstants.EAGAIN) throw error
        }
    }

    /** Called from the VPN reader on every poll cycle. The temporary frame never leaves this method. */
    @Synchronized
    override fun drain(writeFrame: (ByteArray) -> Unit) {
        val flow = opening
        if (!active() || !worker.isRunning() || (flow != null && !gate.mayRelayTcp(flow, peer))) {
            close()
            return
        }
        if (flow == null) return
        val frame = ByteArray(1501)
        try {
            repeat(8) {
                val length = try {
                    Os.read(worker.packetEndpoint(), frame, 0, frame.size)
                } catch (error: ErrnoException) {
                    if (error.errno == OsConstants.EAGAIN) return
                    throw error
                }
                if (length !in 1..1500) return
                val metadata = IpPacketParser.parse(frame, length, strict = true) ?: return@repeat
                val remote = flow.tuple.remote
                val local = flow.tuple.local
                if (metadata.ipVersion == remote.ipVersion && metadata.protocolNumber == remote.protocolNumber &&
                    metadata.sourceAddress == remote.address && metadata.sourcePort == remote.port &&
                    metadata.destinationAddress == local.address && metadata.destinationPort == local.port &&
                    active() && gate.mayRelayTcp(flow, peer)
                ) {
                    val reply = frame.copyOf(length)
                    try {
                        writeFrame(reply)
                    } finally {
                        reply.fill(0)
                    }
                }
            }
        } finally {
            frame.fill(0)
        }
    }

    private fun relay() {
        try {
            AuthenticatedSocksPeer.acceptConnect(listener, password, 1500, ::active, { candidate ->
                synchronized(this) {
                    if (!active() || opening == null) false else {
                        control = candidate
                        true
                    }
                }
            }, { requested -> requested == peer && gate.claimTcpRelay(requested) == opening && opening != null })
                ?.use { proxy ->
                    val flow = opening ?: return
                    Socket().use { server ->
                        synchronized(this) {
                            if (!active()) return
                            upstream = server
                        }
                        NetGuardTcpTestExchange.relayOnNetwork(proxy, server, peer, deadline,
                            { active() && gate.mayRelayTcp(flow, peer) }, service::protect, connectivity, network)
                    }
                }
        } catch (_: Exception) {
            // The VPN reader retires this test relay after a failed connection or teardown.
        } finally {
            finished = true
        }
    }

    @Synchronized
    override fun close() {
        if (closed) return
        closed = true
        runCatching { listener.close() }
        runCatching { control?.close() }
        runCatching { upstream?.close() }
        try {
            worker.close()
        } finally {
            password.fill(0)
        }
    }
}


/** Only the opt-in test package links the native transport. */
internal class NetGuardOwnerTcpVpnService : NetGuardOwnerVpnService() {
    override val supportsTcpTest = true

    override fun openTcpTransport(upstream: Network, gate: NetGuardPacketGate,
        destination: NetGuardDestination, deadline: Long): NetGuardTcpPreviewTransport =
        NetGuardOwnerTcpTransport(this, getSystemService(ConnectivityManager::class.java),
            upstream, gate, destination, deadline)
}
