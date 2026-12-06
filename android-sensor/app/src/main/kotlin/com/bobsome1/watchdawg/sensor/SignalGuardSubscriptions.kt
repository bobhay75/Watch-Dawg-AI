package com.bobsome1.watchdawg.sensor

/** Android-assigned subscription references stay in memory and are never rendered or exported. */
internal data class SignalGuardSubscriptions(
    val active: Int,
    val embedded: Int?,
    val assignments: Set<Assignment>?,
) {
    data class Assignment(val subscriptionId: Int, val slot: Int)

    fun describe(previous: SignalGuardSubscriptions?): String {
        val details = embedded?.let { ", including $it eSIM" }.orEmpty()
        val change = when {
            previous == null -> ""
            active != previous.active || embedded != previous.embedded ->
                "\nAndroid reports different counts since the last review."
            assignments != null && previous.assignments != null && assignments != previous.assignments ->
                "\nAndroid reports a different visible subscription assignment. " +
                    "Android can reassign subscription references during normal changes."
            else -> ""
        }
        return "Monitoring only · $active visible active subscriptions$details$change"
    }
}
