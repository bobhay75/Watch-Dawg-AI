package com.bobsome1.watchdawg.sensor

import java.io.Closeable
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class NetGuardFlowTableTest {
    @Test
    fun preservesLiveSocketsAtCapacityAndReclaimsIdleSlots() {
        var now = 100L
        val table = NetGuardFlowTable<Handle>(2, 20) { now }
        val first = flow(51000)
        val second = flow(51001)
        val a = Handle()
        val b = Handle()
        assertSame(a, table.acquire(first) { a })
        assertSame(b, table.acquire(second) { b })
        assertNull(table.acquire(flow(51002)) { error("Full table must decline before opening a socket") })

        now = 119L
        assertSame(a, table.acquire(first) { error("An existing flow must reuse its socket") })
        now = 120L
        table.reapIdle()
        assertTrue(b.closed)
        assertFalse(a.closed)
        assertTrue(table.isCurrent(first, a))
    }

    @Test
    fun refusedSocketOpenLeavesTheSlotAvailableAndPreservesOtherFlows() {
        val table = NetGuardFlowTable<Handle>(2, 20) { 100 }
        val activeFlow = flow(51000)
        val refusedFlow = flow(51001)
        val active = Handle()
        table.acquire(activeFlow) { active }

        assertNull(table.acquire(refusedFlow) { null })
        assertTrue(table.isCurrent(activeFlow, active))
        assertFalse(active.closed)

        val retry = Handle()
        assertSame(retry, table.acquire(refusedFlow) { retry })
        assertTrue(table.isCurrent(refusedFlow, retry))
    }

    @Test
    fun closesAReusedTupleWhenItsAndroidSigningIdentityChanges() {
        val table = NetGuardFlowTable<Handle>(1, 20) { 100 }
        val first = flow(51000)
        val replacement = first.copy(app = first.app.copy(signerSha256 = "b".repeat(64)))
        val old = Handle()
        val next = Handle()
        table.acquire(first) { old }

        assertSame(next, table.acquire(replacement) { next })
        assertTrue(old.closed)
        assertFalse(table.isCurrent(first, old))
        assertTrue(table.isCurrent(replacement, next))
    }

    @Test
    fun policyReplacementClosesThePreviousSocketForTheSameAppAndTuple() {
        val table = NetGuardFlowTable<Handle>(1, 20) { 100 }
        val previous = flow(51_000).copy(ruleGeneration = 1)
        val current = previous.copy(ruleGeneration = 2)
        val old = Handle()
        val next = Handle()
        assertSame(old, table.acquire(previous) { old })
        assertSame(next, table.acquire(current) { next })
        assertTrue(old.closed)
        assertNull(table.acquire(previous) { error("A stale flow must not reopen") })
        assertTrue(table.isCurrent(current, next))
    }

    @Test
    fun renewingALeaseCannotReuseItsPreviousSocket() {
        val table = NetGuardFlowTable<Handle>(1, 20) { 100 }
        val previous = flow(51_000).copy(ruleGeneration = 1, leaseGeneration = 1)
        val renewed = previous.copy(leaseGeneration = 2)
        val old = Handle()
        val next = Handle()
        table.acquire(previous) { old }
        assertSame(next, table.acquire(renewed) { next })
        assertTrue(old.closed)
        assertNull(table.acquire(previous) { error("A superseded lease must not reopen") })
        assertTrue(table.isCurrent(renewed, next))
    }

    @Test
    fun failsClosedWhenTheMonotonicClockMovesBackward() {
        var now = 100L
        val table = NetGuardFlowTable<Handle>(2, 20) { now }
        val active = Handle()
        table.acquire(flow(51000)) { active }
        now = 90
        assertNull(table.acquire(flow(51001)) { error("An invalid clock must not create a socket") })
        assertTrue(active.closed)
    }

    private fun flow(port: Int) = NetGuardFlowKey(
        NetGuardAppIdentity(10_123, "org.example.net", "a".repeat(64)),
        NetGuardTransportTuple(
            NetGuardLocalEndpoint("198.18.0.1", port),
            NetGuardDestination(4, "198.51.100.7", 17, 5300),
        ),
    )

    private class Handle : Closeable {
        var closed = false
        override fun close() {
            closed = true
        }
    }
}
