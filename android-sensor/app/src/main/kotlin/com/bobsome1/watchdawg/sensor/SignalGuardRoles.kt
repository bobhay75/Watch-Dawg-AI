package com.bobsome1.watchdawg.sensor

/** A missing Android role observation is not evidence that its holder changed. */
internal data class SignalGuardRoles(val phone: String?, val messaging: String?) {
    enum class Role(val label: String) { PHONE("phone"), MESSAGING("messaging") }

    fun changesSince(previous: SignalGuardRoles?): Set<Role> = buildSet {
        if (phone != null && previous?.phone != null && phone != previous.phone) add(Role.PHONE)
        if (messaging != null && previous?.messaging != null && messaging != previous.messaging) add(Role.MESSAGING)
    }

    companion object {
        private const val CORRELATION_WINDOW_MILLIS = 20_000L

        fun reviewMessage(changes: Set<Role>, subscriptionChange: SignalGuardSubscriptions.Change?,
            rolesObservedAt: Long, subscriptionsObservedAt: Long): String? {
            if (changes.isEmpty() || subscriptionChange == null || rolesObservedAt < 0 ||
                subscriptionsObservedAt < rolesObservedAt ||
                subscriptionsObservedAt - rolesObservedAt > CORRELATION_WINDOW_MILLIS
            ) return null
            return "Review suggested · Low severity. This review observed both a subscription change and " +
                "a default app change. Routine device or carrier configuration can explain both."
        }
    }
}
