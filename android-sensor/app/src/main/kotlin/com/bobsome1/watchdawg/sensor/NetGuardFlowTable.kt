package com.bobsome1.watchdawg.sensor

import java.io.Closeable

internal data class NetGuardTransportTuple(
    val local: NetGuardLocalEndpoint,
    val remote: NetGuardDestination,
)

internal data class NetGuardFlowKey(
    val app: NetGuardAppIdentity,
    val tuple: NetGuardTransportTuple,
    val ruleGeneration: Long = 0,
    val leaseGeneration: Long = 0,
)

/** The caller serializes access with the same lock used to send and revoke traffic. */
internal class NetGuardFlowTable<T : Closeable>(
    private val capacity: Int,
    private val idleMillis: Long,
    private val elapsedRealtime: () -> Long,
) {
    private data class Entry<T>(val socket: T, var lastUse: Long)
    private val sockets = mutableMapOf<NetGuardFlowKey, Entry<T>>()
    private var lastClock = -1L

    init {
        require(capacity > 0 && idleMillis > 0)
    }

    fun acquire(flow: NetGuardFlowKey, open: () -> T?): T? {
        val now = maintain() ?: return null
        if (sockets.keys.any { it.tuple == flow.tuple &&
                (it.ruleGeneration > flow.ruleGeneration ||
                    it.ruleGeneration == flow.ruleGeneration && it.app == flow.app &&
                    it.leaseGeneration > flow.leaseGeneration)
            }
        ) return null
        retireWhere { it.tuple == flow.tuple && it != flow }
        sockets[flow]?.let {
            it.lastUse = now
            return it.socket
        }
        if (sockets.size >= capacity) return null
        return open()?.also { sockets[flow] = Entry(it, now) }
    }

    fun isCurrent(flow: NetGuardFlowKey, socket: T): Boolean {
        maintain() ?: return false
        return sockets[flow]?.socket === socket
    }

    fun reapIdle() {
        maintain()
    }

    fun retireWhere(predicate: (NetGuardFlowKey) -> Boolean): Int =
        retireEntries { flow, _ -> predicate(flow) }

    private fun retireEntries(predicate: (NetGuardFlowKey, Entry<T>) -> Boolean): Int {
        var removed = 0
        var failure: Exception? = null
        val entries = sockets.iterator()
        while (entries.hasNext()) {
            val (flow, entry) = entries.next()
            if (!predicate(flow, entry)) continue
            entries.remove()
            removed++
            try {
                entry.socket.close()
            } catch (error: Exception) {
                if (failure == null) failure = error else if (error !== failure) failure.addSuppressed(error)
            }
        }
        failure?.let { throw it }
        return removed
    }

    private fun maintain(): Long? {
        val now = elapsedRealtime()
        if (now < 0 || now < lastClock) {
            retireWhere { true }
            return null
        }
        lastClock = now
        retireEntries { _, entry -> now - entry.lastUse >= idleMillis }
        return now
    }
}
