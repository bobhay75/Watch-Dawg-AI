package com.bobsome1.watchdawg.sensor

/** Android-assigned subscription references stay in memory and are never rendered or exported. */
internal data class SignalGuardSubscriptions(
    val active: Int,
    val embedded: Int?,
    val assignments: Set<Assignment>?,
) {
    data class Assignment(val subscriptionId: Int, val slot: Int)

    enum class Change { COUNTS, ASSIGNMENT }

    fun changeSince(previous: SignalGuardSubscriptions?): Change? = when {
        previous == null -> null
        active != previous.active -> Change.COUNTS
        embedded != null && previous.embedded != null && embedded != previous.embedded -> Change.COUNTS
        assignments != null && previous.assignments != null && assignments != previous.assignments -> Change.ASSIGNMENT
        else -> null
    }

    fun describe(previous: SignalGuardSubscriptions?): String {
        val details = embedded?.let { ", including $it eSIM" }.orEmpty()
        val change = when (changeSince(previous)) {
            Change.COUNTS -> "\nAndroid reports different counts since the last review."
            Change.ASSIGNMENT -> "\nAndroid reports a different visible subscription assignment. " +
                "Android can reassign subscription references during normal changes."
            null -> ""
        }
        return "Monitoring only · $active visible active subscriptions$details$change"
    }
}
