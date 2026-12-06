package com.bobsome1.watchdawg.sensor

/** A missing Android role observation is not evidence that its holder changed. */
internal data class SignalGuardRoles(val phone: String?, val messaging: String?) {
    enum class Role(val label: String) { PHONE("phone"), MESSAGING("messaging") }

    fun changesSince(previous: SignalGuardRoles?): Set<Role> = buildSet {
        if (phone != null && previous?.phone != null && phone != previous.phone) add(Role.PHONE)
        if (messaging != null && previous?.messaging != null && messaging != previous.messaging) add(Role.MESSAGING)
    }

    companion object {
        fun reviewMessage(changes: Set<Role>, subscriptionChange: SignalGuardSubscriptions.Change?): String? {
            if (changes.isEmpty() || subscriptionChange == null) return null
            return "Review suggested · Low severity. Android reported subscription and default app changes since " +
                "the previous review. Routine device or carrier configuration can explain both."
        }
    }
}
