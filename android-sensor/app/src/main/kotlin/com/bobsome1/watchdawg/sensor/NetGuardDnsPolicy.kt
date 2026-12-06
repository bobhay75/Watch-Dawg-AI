package com.bobsome1.watchdawg.sensor

/** Restricts the initial UDP DNS policy path to plain A/AAAA queries for exact names. */
internal object NetGuardDnsPolicy {
    fun permitsQuery(packet: ByteArray, offset: Int, length: Int, allowedNames: Set<String>): Boolean {
        if (offset < 0 || length !in 17..512 || offset > packet.size - length) return false
        val end = offset + length
        if (word(packet, offset + 2) and 0xfeff != 0 || word(packet, offset + 4) != 1 ||
            word(packet, offset + 6) != 0 || word(packet, offset + 8) != 0 || word(packet, offset + 10) != 0
        ) return false

        var cursor = offset + 12
        val name = StringBuilder()
        while (cursor < end) {
            val labelLength = packet[cursor++].toInt() and 0xff
            if (labelLength == 0) {
                if (name.isEmpty() || end - cursor != 4) return false
                val type = word(packet, cursor)
                return (type == 1 || type == 28) && word(packet, cursor + 2) == 1 &&
                    name.toString() in allowedNames
            }
            if (labelLength !in 1..63 || cursor + labelLength > end) return false
            if (name.isNotEmpty()) name.append('.')
            if (name.length + labelLength > 253) return false
            repeat(labelLength) {
                val character = (packet[cursor++].toInt() and 0xff).toChar()
                if (character !in 'A'..'Z' && character !in 'a'..'z' &&
                    character !in '0'..'9' && character != '-'
                ) return false
                name.append(character.lowercaseChar())
            }
        }
        return false
    }

    /** Checks the restricted NXDOMAIN path for an already approved query. */
    fun matchesEmptyNegativeReply(query: ByteArray, offset: Int, length: Int, reply: ByteArray): Boolean {
        if (offset < 0 || length !in 17..512 || offset > query.size - length || reply.size != length) return false
        val responseFlags = word(reply, 2)
        // Allow AA, RD and RA. Require a standard, untruncated NXDOMAIN with no records.
        if (responseFlags and 0xfa7f != 0x8003 ||
            (responseFlags and 0x0100) != (word(query, offset + 2) and 0x0100) ||
            word(reply, 0) != word(query, offset) || word(reply, 4) != 1 ||
            word(reply, 6) != 0 || word(reply, 8) != 0 || word(reply, 10) != 0
        ) return false
        return (12 until length).all { index -> reply[index] == query[offset + index] }
    }

    private fun word(packet: ByteArray, offset: Int): Int =
        ((packet[offset].toInt() and 0xff) shl 8) or (packet[offset + 1].toInt() and 0xff)
}
