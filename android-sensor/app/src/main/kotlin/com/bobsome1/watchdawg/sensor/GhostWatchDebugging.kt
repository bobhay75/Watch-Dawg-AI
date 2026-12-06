package com.bobsome1.watchdawg.sensor

/** Public Android settings indicate configuration, never an active debugging session. */
internal data class GhostWatchDebugging(val developerOptions: State, val adb: State) {
    enum class State(val label: String) {
        ENABLED("Enabled"),
        DISABLED("Disabled"),
        UNVERIFIED("Unverified · Android did not report a known setting"),
        ERROR("Error · Android denied access"),
    }

    fun changedSettings(previous: GhostWatchDebugging?): List<String> = buildList {
        if (developerOptions.changedFrom(previous?.developerOptions)) add("Developer options")
        if (adb.changedFrom(previous?.adb)) add("ADB debugging")
    }

    private fun State.changedFrom(previous: State?): Boolean =
        previous != null && previous != this && reported() && previous.reported()

    private fun State.reported(): Boolean = this == State.ENABLED || this == State.DISABLED

    companion object {
        fun parse(value: String?): State = when (value) {
            "1" -> State.ENABLED
            "0" -> State.DISABLED
            else -> State.UNVERIFIED
        }
    }
}
