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

    /** Validates a reply against the exact already-authorized DNS question. */
    fun matchesApprovedReply(query: ByteArray, offset: Int, length: Int, reply: ByteArray): Boolean =
        matchesEmptyNegativeReply(query, offset, length, reply) ||
            matchesDirectAddressReply(query, offset, length, reply)

    /** Checks the restricted NXDOMAIN path for an already approved query. */
    fun matchesEmptyNegativeReply(query: ByteArray, offset: Int, length: Int, reply: ByteArray): Boolean {
        return reply.size == length && matchesReplyQuestion(query, offset, length, reply, 0x8003) &&
            word(reply, 6) == 0
    }

    /** Accepts direct IN address answers for the approved name, without aliases or extra sections. */
    fun matchesDirectAddressReply(query: ByteArray, offset: Int, length: Int, reply: ByteArray): Boolean {
        if (!matchesReplyQuestion(query, offset, length, reply, 0x8000)) return false
        val expectedType = word(query, offset + length - 4)
        val addressLength = when (expectedType) {
            1 -> 4
            28 -> 16
            else -> return false
        }
        val answers = word(reply, 6)
        if (answers !in 1..(reply.size - length) / (12 + addressLength)) return false
        var cursor = length
        repeat(answers) {
            // Support a pointer to the question or the identical uncompressed question name.
            val nameLength = length - 16
            cursor += if (reply.size - cursor >= 2 && word(reply, cursor) == 0xc00c) {
                2
            } else {
                if (reply.size - cursor < nameLength ||
                    (0 until nameLength).any { reply[cursor + it] != query[offset + 12 + it] }
                ) return false
                nameLength
            }
            if (reply.size - cursor < 10 + addressLength || word(reply, cursor) != expectedType ||
                word(reply, cursor + 2) != 1 || word(reply, cursor + 8) != addressLength
            ) return false
            cursor += 10 + addressLength
        }
        return cursor == reply.size
    }

    private fun matchesReplyQuestion(query: ByteArray, offset: Int, length: Int, reply: ByteArray,
        expectedFlags: Int): Boolean {
        if (offset < 0 || length !in 17..512 || offset > query.size - length || reply.size !in length..512) return false
        val responseFlags = word(reply, 2)
        // Allow AA, RD and RA flags, require a standard untruncated response.
        if (responseFlags and 0xfa7f != expectedFlags ||
            (responseFlags and 0x0100) != (word(query, offset + 2) and 0x0100) ||
            word(reply, 0) != word(query, offset) || word(reply, 4) != 1 ||
            word(reply, 8) != 0 || word(reply, 10) != 0
        ) return false
        return (12 until length).all { index -> reply[index] == query[offset + index] }
    }

    private fun word(packet: ByteArray, offset: Int): Int =
        ((packet[offset].toInt() and 0xff) shl 8) or (packet[offset + 1].toInt() and 0xff)
}
