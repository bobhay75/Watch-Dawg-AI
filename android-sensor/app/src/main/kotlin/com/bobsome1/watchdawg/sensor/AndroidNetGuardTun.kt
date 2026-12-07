package com.bobsome1.watchdawg.sensor

import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import java.io.FileDescriptor

/** Reads complete packets from one owned TUN descriptor and clears the reusable frame buffer. */
internal object AndroidNetGuardTun {
    fun readFrames(descriptor: FileDescriptor, mtu: Int, isActive: () -> Boolean, maintain: () -> Unit,
        handle: (ByteArray, Int) -> Unit) {
        require(mtu in 1280..65535)
        // The extra byte distinguishes a full-sized frame from a truncated oversized one.
        val frame = ByteArray(mtu + 1)
        val poll = StructPollfd().apply {
            fd = descriptor
            events = OsConstants.POLLIN.toShort()
        }
        val descriptors = arrayOf(poll)
        val unavailable = OsConstants.POLLERR or OsConstants.POLLHUP or OsConstants.POLLNVAL
        try {
            while (isActive()) {
                val available = Os.poll(descriptors, 250)
                if (!isActive()) return
                maintain()
                if (available == 0) continue
                val events = poll.revents.toInt()
                if (events and unavailable != 0 || events and OsConstants.POLLIN == 0 || !isActive()) return
                val length = Os.read(descriptor, frame, 0, frame.size)
                if (length <= 0) return
                try {
                    if (length <= mtu && isActive()) handle(frame, length)
                } finally {
                    frame.fill(0, 0, length)
                }
            }
        } finally {
            frame.fill(0)
        }
    }

    fun writeFrame(descriptor: FileDescriptor, frame: ByteArray, mtu: Int) {
        require(frame.size in 1..mtu)
        check(Os.write(descriptor, frame, 0, frame.size) == frame.size)
    }
}
